@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.log
import io.ktor.server.plugins.origin
import io.ktor.server.response.header
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.secureZero
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.tools.server.BoundedBodyResult
import org.multipaz.tools.server.readBoundedBody
import org.multipaz.tools.server.requireJsonContentType
import org.multipaz.tools.server.resolveClientIp
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import java.net.URLDecoder
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private val json = Json {
    ignoreUnknownKeys = false
    encodeDefaults = true
}

private val ALLOWED_ASSET_TYPES = mapOf(
    "logo.png" to ContentType.Image.PNG,
    "card-mdl.jpg" to ContentType.Image.JPEG,
    "card-photoid.jpg" to ContentType.Image.JPEG,
    "card-pid.jpg" to ContentType.Image.JPEG,
    "card-pid-sd-jwt.jpg" to ContentType.Image.JPEG,
    "card-age-verification.jpg" to ContentType.Image.JPEG,
    "card-payment-mdoc.jpg" to ContentType.Image.JPEG,
    "card-payment-sd-jwt.jpg" to ContentType.Image.JPEG,
    "card-loyalty.jpg" to ContentType.Image.JPEG,
    "card-movie-mdoc.jpg" to ContentType.Image.JPEG,
    "card-movie-sd-jwt.jpg" to ContentType.Image.JPEG,
)

private val SAFE_ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,64}$")
private const val MAX_PROTOCOL_BODY_BYTES = 512 * 1024
private const val MAX_DRAFT_BODY_BYTES = 4 * 1024 * 1024
private const val MAX_PREVIEW_BODY_BYTES = 3 * 1024 * 1024
private const val DEFAULT_OFFER_MAX_REQUESTS = 10
private const val DEFAULT_PREVIEW_MAX_REQUESTS = 60
private const val DEFAULT_CARD_ART_MAX_REQUESTS = 60
private const val DEFAULT_RANDOMIZE_MAX_REQUESTS = 120
private const val DEFAULT_CERT_MAX_REQUESTS = 30
private const val DEFAULT_STATUS_LIST_MAX_REQUESTS = 120
private const val DEFAULT_MPZPASS_GENERATE_MAX_REQUESTS = 10
private const val DEFAULT_MPZPASS_DOWNLOAD_MAX_REQUESTS = 60
private val RATE_LIMIT_WINDOW = 1.minutes
private val ContentTypeMpzPass = ContentType("application", "vnd.multipaz.mpzpass")

/**
 * Bounded per-IP sliding-window rate limiter protecting unauthenticated state-creating and
 * native-decoding issuer SPA endpoints.
 */
private class IssuerIpRateLimiter(
    private val maxRequests: Int,
    private val window: Duration,
    private val clock: Clock,
    private val maxTrackedIps: Int = 4096,
) {
    private val mutex = Mutex()
    private val attemptsByIp = mutableMapOf<String, MutableList<Instant>>()

    suspend fun tryAcquire(clientIp: String): Boolean {
        val now = clock.now()
        val cutoff = now - window
        return mutex.withLock {
            val emptyIps = mutableListOf<String>()
            for ((ip, list) in attemptsByIp) {
                list.removeAll { it < cutoff }
                if (list.isEmpty()) emptyIps.add(ip)
            }
            emptyIps.forEach { attemptsByIp.remove(it) }
            val list = attemptsByIp.getOrPut(clientIp) { mutableListOf() }
            if (list.size >= maxRequests) {
                return@withLock false
            }
            list.add(now)
            while (attemptsByIp.size > maxTrackedIps) {
                val oldestKey = attemptsByIp
                    .minByOrNull { it.value.lastOrNull() ?: Instant.DISTANT_PAST }
                    ?.key ?: break
                attemptsByIp.remove(oldestKey)
            }
            true
        }
    }
}

private val ContentTypePem = ContentType("application", "x-pem-file")
private val ContentTypePkixCert = ContentType("application", "pkix-cert")

@Serializable
private data class ImagePreviewRequestDto(
    @SerialName("raw_base64") val rawBase64: String? = null,
    @SerialName("unmodified_ref") val unmodifiedRef: String? = null,
    @SerialName("max_bytes") val maxBytes: Int? = null,
)

@Serializable
private data class ImagePreviewResponseDto(
    @SerialName("media_type") val mediaType: String,
    @SerialName("byte_size") val byteSize: Int,
    @SerialName("preview_data_uri") val previewDataUri: String,
)

private suspend fun ApplicationCall.respondProtocol(resp: ProtocolHttpResponse) {
    for ((k, v) in resp.headers) {
        response.header(k, v)
    }
    respondText(resp.body, resp.contentType, resp.status)
}

private suspend fun ApplicationCall.respondOAuthError(
    status: HttpStatusCode,
    error: String,
    description: String,
) {
    respondText(
        buildJsonObject {
            put("error", error)
            put("error_description", description)
        }.toString(),
        ContentType.Application.Json,
        status,
    )
}

private suspend fun handleProtocolCall(
    call: ApplicationCall,
    logLabel: String,
    block: suspend () -> ProtocolHttpResponse,
) {
    try {
        call.respondProtocol(block())
    } catch (e: OpenId4VciProtocolException) {
        call.respondOAuthError(e.status, e.error, e.description)
    } catch (e: IllegalArgumentException) {
        call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid request")
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        call.application.log.error("Error handling $logLabel", e)
        call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
    }
}

private suspend fun readBoundedFormParameters(call: ApplicationCall): Parameters {
    val res = readBoundedBody(call, MAX_PROTOCOL_BODY_BYTES)
    val bytes = when (res) {
        is BoundedBodyResult.Ok -> res.bytes
        is BoundedBodyResult.Error -> {
            throw OpenId4VciProtocolException(res.status, "invalid_request", res.message)
        }
    }
    val text = bytes.decodeToString()
    return Parameters.build {
        for (pair in text.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val key = if (idx >= 0) URLDecoder.decode(pair.substring(0, idx), Charsets.UTF_8)
            else URLDecoder.decode(pair, Charsets.UTF_8)
            val value = if (idx >= 0) URLDecoder.decode(pair.substring(idx + 1), Charsets.UTF_8) else ""
            append(key, value)
        }
    }
}

/**
 * Registers all OpenID4VCI protocol endpoints, well-known metadata documents, issuer assets, and
 * supporting SPA APIs for `/issuer` and `/issuer/authorize`.
 *
 * Must be registered **before** `singlePageApplication` so protocol routes take precedence while
 * `GET /issuer` and `GET /issuer/authorize` continue falling through to `index.html`.
 */
fun Route.configureIssuerEndpoints(
    service: OpenId4VciService,
    trustedProxies: Set<String> = emptySet(),
    clock: Clock = Clock.System,
    offerRateLimitPerMinute: Int = DEFAULT_OFFER_MAX_REQUESTS,
    previewRateLimitPerMinute: Int = DEFAULT_PREVIEW_MAX_REQUESTS,
    cardArtRateLimitPerMinute: Int = DEFAULT_CARD_ART_MAX_REQUESTS,
    randomizeRateLimitPerMinute: Int = DEFAULT_RANDOMIZE_MAX_REQUESTS,
    certRateLimitPerMinute: Int = DEFAULT_CERT_MAX_REQUESTS,
    statusListRateLimitPerMinute: Int = DEFAULT_STATUS_LIST_MAX_REQUESTS,
    mpzPassGenerateRateLimitPerMinute: Int = DEFAULT_MPZPASS_GENERATE_MAX_REQUESTS,
    mpzPassDownloadRateLimitPerMinute: Int = DEFAULT_MPZPASS_DOWNLOAD_MAX_REQUESTS,
) {
    val offerRateLimiter = IssuerIpRateLimiter(offerRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val previewRateLimiter = IssuerIpRateLimiter(previewRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val cardArtRateLimiter = IssuerIpRateLimiter(cardArtRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val randomizeRateLimiter = IssuerIpRateLimiter(randomizeRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val certRateLimiter = IssuerIpRateLimiter(certRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val statusListRateLimiter = IssuerIpRateLimiter(statusListRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val mpzPassGenerateRateLimiter = IssuerIpRateLimiter(mpzPassGenerateRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    val mpzPassDownloadRateLimiter = IssuerIpRateLimiter(mpzPassDownloadRateLimitPerMinute, RATE_LIMIT_WINDOW, clock)
    // OpenID4VCI & RFC 8414 well-known metadata (canonical and scoped /issuer/p/{profile} aliases).
    val serveCredentialIssuerMetadata: suspend (ApplicationCall, String?) -> Unit = { call, profile ->
        handleProtocolCall(call, "credential-issuer metadata") {
            val body = service.buildCredentialIssuerMetadata(profile).toString()
            ProtocolHttpResponse(HttpStatusCode.OK, ContentType.Application.Json, body)
        }
    }
    val serveOauthMetadata: suspend (ApplicationCall, String?) -> Unit = { call, profile ->
        handleProtocolCall(call, "oauth-authorization-server metadata") {
            val body = service.buildOauthAuthorizationServerMetadata(profile).toString()
            ProtocolHttpResponse(HttpStatusCode.OK, ContentType.Application.Json, body)
        }
    }
    get("/.well-known/openid-credential-issuer/issuer") { serveCredentialIssuerMetadata(call, null) }
    get("/issuer/.well-known/openid-credential-issuer") { serveCredentialIssuerMetadata(call, null) }
    get("/.well-known/oauth-authorization-server/issuer") { serveOauthMetadata(call, null) }
    get("/issuer/.well-known/oauth-authorization-server") { serveOauthMetadata(call, null) }
    get("/.well-known/openid-credential-issuer/issuer/p/{profile}") {
        serveCredentialIssuerMetadata(call, call.parameters["profile"])
    }
    get("/issuer/p/{profile}/.well-known/openid-credential-issuer") {
        serveCredentialIssuerMetadata(call, call.parameters["profile"])
    }
    get("/.well-known/oauth-authorization-server/issuer/p/{profile}") {
        serveOauthMetadata(call, call.parameters["profile"])
    }
    get("/issuer/p/{profile}/.well-known/oauth-authorization-server") {
        serveOauthMetadata(call, call.parameters["profile"])
    }

    // OpenID4VCI protocol endpoints.
    post("/issuer/challenge") {
        handleProtocolCall(call, "/issuer/challenge") { service.handleChallenge() }
    }
    post("/issuer/nonce") {
        handleProtocolCall(call, "/issuer/nonce") { service.handleNonce() }
    }
    post("/issuer/par") {
        handleProtocolCall(call, "/issuer/par") {
            val params = readBoundedFormParameters(call)
            service.handlePar(call.request, params, profileSlug = null)
        }
    }
    post("/issuer/p/{profile}/par") {
        handleProtocolCall(call, "/issuer/p/{profile}/par") {
            val params = readBoundedFormParameters(call)
            service.handlePar(call.request, params, profileSlug = call.parameters["profile"])
        }
    }
    post("/issuer/token") {
        handleProtocolCall(call, "/issuer/token") {
            val params = readBoundedFormParameters(call)
            service.handleToken(call.request, params, profileSlug = null)
        }
    }
    post("/issuer/p/{profile}/token") {
        handleProtocolCall(call, "/issuer/p/{profile}/token") {
            val params = readBoundedFormParameters(call)
            service.handleToken(call.request, params, profileSlug = call.parameters["profile"])
        }
    }
    post("/issuer/credential") {
        handleProtocolCall(call, "/issuer/credential") {
            val bodyBytes = when (val res = readBoundedBody(call, MAX_PROTOCOL_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> throw OpenId4VciProtocolException(res.status, "invalid_request", res.message)
            }
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            service.handleCredential(call.request, bodyBytes.decodeToString(), clientIp, profileSlug = null)
        }
    }
    post("/issuer/p/{profile}/credential") {
        handleProtocolCall(call, "/issuer/p/{profile}/credential") {
            val bodyBytes = when (val res = readBoundedBody(call, MAX_PROTOCOL_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> throw OpenId4VciProtocolException(res.status, "invalid_request", res.message)
            }
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            service.handleCredential(
                call.request,
                bodyBytes.decodeToString(),
                clientIp,
                profileSlug = call.parameters["profile"],
            )
        }
    }

    // IETF Token Status List and revocation aggregation endpoints.
    get("/issuer/status-list/aggregation/{root}") {
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!statusListRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many status list requests. Try again later.",
            )
            return@get
        }
        val statusListService = service.statusListService ?: run {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Status lists are not enabled")
            return@get
        }
        val rawRoot = call.parameters["root"].orEmpty().trim()
        val profile = IacaRootProfile.fromId(rawRoot) ?: run {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown IACA root '$rawRoot'")
            return@get
        }
        if (call.response.headers[HttpHeaders.CacheControl] == null) {
            call.response.header(HttpHeaders.CacheControl, "no-cache")
        }
        val manifest = statusListService.buildAggregationManifestJson(profile)
        call.respondText(manifest, ContentType.Application.Json, HttpStatusCode.OK)
    }

    get("/issuer/status-list/{listId}") {
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!statusListRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many status list requests. Try again later.",
            )
            return@get
        }
        val statusListService = service.statusListService ?: run {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Status lists are not enabled")
            return@get
        }
        val listId = call.parameters["listId"].orEmpty()
        if (!SAFE_ID_REGEX.matches(listId)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid status list id")
            return@get
        }
        val result = statusListService.getStatusListHttpResponse(
            listId = listId,
            acceptHeader = call.request.headers[HttpHeaders.Accept],
            ifNoneMatchHeader = call.request.headers[HttpHeaders.IfNoneMatch],
        )
        when (result) {
            is StatusListHttpResult.NotFound -> {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Status list not found")
            }
            is StatusListHttpResult.NotAcceptable -> {
                call.respondOAuthError(
                    HttpStatusCode.NotAcceptable,
                    "not_acceptable",
                    "Requested media type is not supported (expected application/statuslist+cwt or application/statuslist+jwt)",
                )
            }
            is StatusListHttpResult.NotModified -> {
                call.response.header(HttpHeaders.ETag, result.etag)
                call.response.header(HttpHeaders.LastModified, result.lastModified)
                call.response.header(HttpHeaders.Vary, HttpHeaders.Accept)
                if (call.response.headers[HttpHeaders.CacheControl] == null) {
                    call.response.header(HttpHeaders.CacheControl, "no-cache")
                }
                call.respondText("", status = HttpStatusCode.NotModified)
            }
            is StatusListHttpResult.Ok -> {
                call.response.header(HttpHeaders.ETag, result.etag)
                call.response.header(HttpHeaders.LastModified, result.lastModified)
                call.response.header(HttpHeaders.Vary, HttpHeaders.Accept)
                if (call.response.headers[HttpHeaders.CacheControl] == null) {
                    call.response.header(HttpHeaders.CacheControl, "no-cache")
                }
                call.respondBytes(result.bytes.toByteArray(), result.contentType, HttpStatusCode.OK)
            }
        }
    }

    // Certificates (IACA roots & DS signing certs).
    suspend fun serveIacaPem(call: ApplicationCall, rawRoot: String?) {
        val profile = if (rawRoot.isNullOrBlank()) {
            IacaRootProfile.P384
        } else {
            IacaRootProfile.fromId(rawRoot.trim())
        }
        if (profile == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown IACA root '$rawRoot'")
            return
        }
        val filename = if (rawRoot.isNullOrBlank()) {
            "multipaz-tools-issuer-iaca.pem"
        } else {
            "multipaz-tools-issuer-iaca-${profile.id}.pem"
        }
        call.response.header(
            HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment
                .withParameter(ContentDisposition.Parameters.FileName, filename)
                .toString(),
        )
        call.respondText(service.keyService.getIacaCert(profile).toPem(), ContentTypePem, HttpStatusCode.OK)
    }

    suspend fun serveIacaDer(call: ApplicationCall, rawRoot: String?) {
        val profile = if (rawRoot.isNullOrBlank()) {
            IacaRootProfile.P384
        } else {
            IacaRootProfile.fromId(rawRoot.trim())
        }
        if (profile == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown IACA root '$rawRoot'")
            return
        }
        val filename = if (rawRoot.isNullOrBlank()) {
            "multipaz-tools-issuer-iaca.der"
        } else {
            "multipaz-tools-issuer-iaca-${profile.id}.der"
        }
        call.response.header(
            HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment
                .withParameter(ContentDisposition.Parameters.FileName, filename)
                .toString(),
        )
        call.respondBytes(
            service.keyService.getIacaCert(profile).encoded.toByteArray(),
            ContentTypePkixCert,
            HttpStatusCode.OK,
        )
    }

    get("/issuer/iaca.pem") { serveIacaPem(call, call.request.queryParameters["root"]) }
    get("/issuer/iaca.der") { serveIacaDer(call, call.request.queryParameters["root"]) }
    get("/issuer/iaca/{root}.pem") { serveIacaPem(call, call.parameters["root"]) }
    get("/issuer/iaca/{root}.der") { serveIacaDer(call, call.parameters["root"]) }

    get("/issuer/signing_certificate") {
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!certRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many signing certificate requests. Try again later.",
            )
            return@get
        }
        val credId = call.request.queryParameters["credential_id"]
        val factory = if (credId != null) {
            service.registry.byId[credId] ?: run {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown credential_id '$credId'")
                return@get
            }
        } else null
        val rawRoot = call.request.queryParameters["root"]?.trim()?.takeIf { it.isNotEmpty() }
        val profile = if (rawRoot == null) {
            IacaRootProfile.P384
        } else {
            IacaRootProfile.fromId(rawRoot) ?: run {
                call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Unknown IACA root '$rawRoot'")
                return@get
            }
        }
        val rawAlg = call.request.queryParameters["alg"]?.trim()?.takeIf { it.isNotEmpty() }
        val alg = if (rawAlg == null) {
            if (rawRoot != null) profile.defaultDsAlgorithm else Algorithm.ESP256
        } else {
            IssuerCryptoCatalog.findSupportedSigningAlgorithm(rawAlg) ?: run {
                call.respondOAuthError(
                    HttpStatusCode.BadRequest,
                    "invalid_request",
                    "Unsupported signing algorithm '$rawAlg'",
                )
                return@get
            }
        }
        if (factory != null) {
            val allowed = when (factory.format) {
                is CredentialFormat.Mdoc -> IssuerCryptoCatalog.isAllowedForMdoc(alg)
                is CredentialFormat.SdJwt -> IssuerCryptoCatalog.isAllowedForSdJwt(alg)
            }
            if (!allowed) {
                val reason = if (factory.format is CredentialFormat.Mdoc && alg.keySizeBits != null) {
                    "RSA signing algorithm '${alg.name}' is not allowed for ISO mdoc credentials"
                } else {
                    "Signing algorithm '${alg.name}' is not allowed for credential '$credId'"
                }
                call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", reason)
                return@get
            }
        }
        val dsCert = service.keyService.getDsSigningKey(profile, alg).certChain.certificates.first()
        call.respondText(dsCert.toPem(), ContentTypePem, HttpStatusCode.OK)
    }

    // Whitelisted card artwork assets.
    get("/issuer/assets/{name}") {
        val name = call.parameters["name"] ?: ""
        val contentType = ALLOWED_ASSET_TYPES[name]
        if (contentType == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Asset not found")
            return@get
        }
        val stream = OpenId4VciService::class.java.getResourceAsStream("/issuer/assets/$name")
        if (stream == null) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Asset missing")
            return@get
        }
        call.respondBytes(stream.use { it.readAllBytes() }, contentType, HttpStatusCode.OK)
    }

    // Public SPA API endpoints.
    get("/api/issuer/info") {
        try {
            val info = service.getIssuerInfo()
            call.respondText(
                json.encodeToString(IssuerInfoDto.serializer(), info),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/info", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("/api/issuer/identities") {
        try {
            val list = service.systemOfRecordStore.listIdentitySummaries()
            call.respondText(
                json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), list),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/identities", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("/api/issuer/identities/{id}/portrait") {
        val id = call.parameters["id"] ?: ""
        if (!SAFE_ID_REGEX.matches(id)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid identity id")
            return@get
        }
        try {
            val preview = service.systemOfRecordStore.getPortraitPreview(id)
            if (preview == null) {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Portrait not found")
                return@get
            }
            call.response.header(HttpHeaders.CacheControl, "no-store")
            val ct = ContentType.parse(preview.mediaType)
            call.respondBytes(preview.bytes.toByteArray(), ct, HttpStatusCode.OK)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error serving portrait for $id", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to load portrait")
        }
    }

    get("/api/issuer/identities/{id}/signature") {
        val id = call.parameters["id"] ?: ""
        if (!SAFE_ID_REGEX.matches(id)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid identity id")
            return@get
        }
        try {
            val preview = service.systemOfRecordStore.getSignaturePreview(id)
            if (preview == null) {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Signature not found")
                return@get
            }
            call.response.header(HttpHeaders.CacheControl, "no-store")
            val ct = ContentType.parse(preview.mediaType)
            call.respondBytes(preview.bytes.toByteArray(), ct, HttpStatusCode.OK)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error serving signature for $id", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to load signature")
        }
    }

    get("/api/issuer/draft") {
        val configId = call.request.queryParameters["configuration_id"]?.trim().orEmpty()
        val identityId = call.request.queryParameters["identity_id"]?.trim().orEmpty()
        val proofProfileParam = call.request.queryParameters["proof_profile"]?.trim()?.takeIf { it.isNotEmpty() }
        val factory = service.registry.byId[configId]
        if (factory == null) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Unknown configuration_id '$configId'")
            return@get
        }
        val proofPolicyOverride = if (proofProfileParam != null) {
            try {
                val decoded = ProofPolicyCodec.decode(proofProfileParam)
                if (decoded.keyless && !factory.supportsKeyless) {
                    call.respondOAuthError(
                        HttpStatusCode.BadRequest,
                        "invalid_request",
                        "Keyless proof profile is not supported for '$configId'",
                    )
                    return@get
                }
                decoded
            } catch (e: IllegalArgumentException) {
                call.respondOAuthError(
                    HttpStatusCode.BadRequest,
                    "invalid_request",
                    e.message ?: "Invalid proof_profile",
                )
                return@get
            }
        } else {
            null
        }
        val identity = if (identityId.isEmpty()) {
            if (factory.requiresIdentity) {
                call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "identity_id is required for '$configId'")
                return@get
            }
            null
        } else {
            service.systemOfRecordStore.getIdentity(identityId) ?: run {
                call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown identity_id '$identityId'")
                return@get
            }
        }
        val draft = factory.buildDraft(
            identity = identity,
            systemOfRecordStore = service.systemOfRecordStore,
            now = clock.now(),
            random = service.random,
            proofPolicyOverride = proofPolicyOverride,
        )
        call.response.header(HttpHeaders.CacheControl, "no-store")
        call.respondText(
            json.encodeToString(CredentialClaimsDraft.serializer(), draft),
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }

    get("/api/issuer/randomize") {
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!randomizeRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many randomize requests. Try again later.",
            )
            return@get
        }
        val kind = call.request.queryParameters["kind"]?.trim().orEmpty()
        val birthDate = call.request.queryParameters["birth_date"]?.trim()
        val givenName = call.request.queryParameters["given_name"]?.trim()
        try {
            val resp = CredentialFieldRandomizer.randomize(
                kind = kind,
                now = clock.now(),
                birthDateRaw = birthDate,
                givenName = givenName,
                random = service.random,
            )
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respondText(
                json.encodeToString(RandomizeFieldResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid randomizer request")
        }
    }

    post("/api/issuer/preview-image") {
        if (!requireJsonContentType(call)) return@post
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!previewRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many image preview requests. Try again later.",
            )
            return@post
        }
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_PREVIEW_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(ImagePreviewRequestDto.serializer(), bytes.decodeToString())
            val rawAndMime = when {
                !req.rawBase64.isNullOrBlank() -> {
                    val maxB64Len = (SystemOfRecordStore.MAX_IMAGE_BYTES * 4) / 3 + 16
                    require(req.rawBase64.length <= maxB64Len) {
                        "Image exceeds maximum size of ${SystemOfRecordStore.MAX_IMAGE_BYTES} bytes"
                    }
                    val raw = req.rawBase64.filterNot { it.isWhitespace() }.fromBase64()
                    require(raw.size in 4..SystemOfRecordStore.MAX_IMAGE_BYTES) {
                        "Image exceeds maximum size of ${SystemOfRecordStore.MAX_IMAGE_BYTES} bytes"
                    }
                    val detectedMime = SystemOfRecordStore.detectSupportedImageMime(raw.toByteArray())
                        ?: throw IllegalArgumentException("Unsupported image format (expected JPEG, PNG, WebP, or JPEG2000)")
                    raw to detectedMime
                }
                !req.unmodifiedRef.isNullOrBlank() -> {
                    val ref = req.unmodifiedRef.trim()
                    val loaded = when {
                        ref.startsWith("identity_portrait:") -> {
                            val id = ref.removePrefix("identity_portrait:")
                            require(SAFE_ID_REGEX.matches(id)) { "Invalid unmodified_ref" }
                            service.systemOfRecordStore.getPortraitRaw(id)
                        }
                        ref.startsWith("identity_signature:") -> {
                            val id = ref.removePrefix("identity_signature:")
                            require(SAFE_ID_REGEX.matches(id)) { "Invalid unmodified_ref" }
                            service.systemOfRecordStore.getSignatureRaw(id)
                        }
                        else -> throw IllegalArgumentException("Invalid unmodified_ref")
                    }
                    if (loaded == null) {
                        call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Referenced image not found")
                        return@post
                    }
                    loaded
                }
                else -> throw IllegalArgumentException("Either raw_base64 or unmodified_ref must be provided")
            }
            val finalImage = if (req.maxBytes != null) {
                withContext(Dispatchers.Default) {
                    PortraitEncoder.encodeToMaxBytes(rawAndMime.first, rawAndMime.second, req.maxBytes)
                }
            } else {
                ResolvedImage(bytes = rawAndMime.first, mediaType = rawAndMime.second)
            }
            val preview = if (SystemOfRecordStore.isJpeg2000Mime(finalImage.mediaType)) {
                withContext(Dispatchers.Default) {
                    SystemOfRecordStore.decodeJpeg2000Preview(finalImage.bytes)
                }
            } else {
                DecodedImagePreview(mediaType = finalImage.mediaType, bytes = finalImage.bytes)
            }
            val resp = ImagePreviewResponseDto(
                mediaType = finalImage.mediaType,
                byteSize = finalImage.bytes.size,
                previewDataUri = "data:${preview.mediaType};base64,${preview.bytes.toBase64()}",
            )
            if (call.response.headers[HttpHeaders.CacheControl] == null) {
                call.response.header(HttpHeaders.CacheControl, "no-store")
            }
            call.respondText(
                json.encodeToString(ImagePreviewResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid image")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/preview-image", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to decode image preview")
        }
    }

    post("/api/issuer/card-art-preview") {
        if (!requireJsonContentType(call)) return@post
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!cardArtRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many card art preview requests. Try again later.",
            )
            return@post
        }
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_DRAFT_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(CardArtPreviewRequestDto.serializer(), bytes.decodeToString())
            val resp = service.renderCardArtPreview(req)
            if (call.response.headers[HttpHeaders.CacheControl] == null) {
                call.response.header(HttpHeaders.CacheControl, "no-store")
            }
            call.respondText(
                json.encodeToString(CardArtPreviewResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid card art request")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/card-art-preview", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to render card art")
        }
    }

    post("/api/issuer/mpzpass") {
        if (!requireJsonContentType(call)) return@post
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!mpzPassGenerateRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many .mpzpass generation requests. Try again later.",
            )
            return@post
        }
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_DRAFT_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(MpzPassGenerateRequestDto.serializer(), bytes.decodeToString())
            val resp = service.generateMpzPass(req, clientIp)
            if (call.response.headers[HttpHeaders.CacheControl] == null) {
                call.response.header(HttpHeaders.CacheControl, "no-store")
            }
            call.respondText(
                json.encodeToString(MpzPassGenerateResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid .mpzpass request")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/mpzpass", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Failed to generate .mpzpass")
        }
    }

    get("/issuer/mpzpass/{file}") {
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!mpzPassDownloadRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many .mpzpass download requests. Try again later.",
            )
            return@get
        }
        val file = call.parameters["file"].orEmpty()
        if (!file.endsWith(".mpzpass")) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid .mpzpass download path")
            return@get
        }
        val token = file.removeSuffix(".mpzpass")
        if (!MPZPASS_SAFE_TOKEN_REGEX.matches(token)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid .mpzpass token")
            return@get
        }
        val artifact = service.mpzPassArtifactStore.get(token) ?: run {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", ".mpzpass download not found or expired")
            return@get
        }
        val bytesToSend = artifact.bytes
        var writerInvokedOrScheduled = false
        try {
            if (call.response.headers[HttpHeaders.CacheControl] == null) {
                call.response.header(HttpHeaders.CacheControl, "no-store")
            }
            if (call.response.headers[HttpHeaders.Pragma] == null) {
                call.response.header(HttpHeaders.Pragma, "no-cache")
            }
            call.response.header(
                HttpHeaders.ContentDisposition,
                ContentDisposition.Attachment
                    .withParameter(ContentDisposition.Parameters.FileName, artifact.filename)
                    .toString(),
            )
            // Stream via ByteWriteChannel and zero inside the writer's finally block:
            // - Netty's respondBytes wraps ByteArray zero-copy via Unpooled.wrappedBuffer and
            //   flushes asynchronously.
            // - TestApplicationResponse.respondWriteChannelContent launches writer {}
            //   asynchronously and returns before the lambda runs.
            // writeFully copies bytesToSend into kotlinx.io Buffer segments before returning, so
            // zeroing in the writer's finally block guarantees intact transmission on both engines
            // while still wiping the buffer on completion, error, or cancellation.
            val contentLength = bytesToSend.size.toLong()
            writerInvokedOrScheduled = true
            call.respondBytesWriter(
                contentType = ContentTypeMpzPass,
                status = HttpStatusCode.OK,
                contentLength = contentLength,
            ) {
                try {
                    writeFully(bytesToSend)
                    flush()
                } finally {
                    bytesToSend.secureZero()
                }
            }
        } catch (t: Throwable) {
            bytesToSend.secureZero()
            throw t
        } finally {
            if (!writerInvokedOrScheduled) {
                bytesToSend.secureZero()
            }
        }
    }

    post("/api/issuer/preauthorized-offer") {
        if (!requireJsonContentType(call)) return@post
        val clientIp = resolveClientIp(
            remoteHost = call.request.origin.remoteHost,
            xForwardedFor = call.request.headers["X-Forwarded-For"],
            trustedProxies = trustedProxies,
        )
        if (!offerRateLimiter.tryAcquire(clientIp)) {
            call.respondOAuthError(
                HttpStatusCode.TooManyRequests,
                "rate_limit_exceeded",
                "Too many offer creation requests. Try again later.",
            )
            return@post
        }
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_DRAFT_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(PreauthorizedOfferRequestDto.serializer(), bytes.decodeToString())
            val resp = service.createPreauthorizedOffer(req)
            call.respondText(
                json.encodeToString(PreauthorizedOfferResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid offer request")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/preauthorized-offer", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("/api/issuer/authorize-session") {
        val requestUri = call.request.queryParameters["request_uri"]?.trim().orEmpty()
        try {
            val info = service.getAuthorizeSessionInfo(requestUri)
            call.respondText(
                json.encodeToString(AuthorizeSessionInfoDto.serializer(), info),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/authorize-session", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    post("/api/issuer/authorize-decision") {
        if (!requireJsonContentType(call)) return@post
        try {
            val bytes = when (val res = readBoundedBody(call, MAX_DRAFT_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondOAuthError(res.status, "invalid_request", res.message)
                    return@post
                }
            }
            val req = json.decodeFromString(AuthorizeDecisionRequestDto.serializer(), bytes.decodeToString())
            val resp = service.submitAuthorizeDecision(req)
            call.respondText(
                json.encodeToString(AuthorizeDecisionResponseDto.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: OpenId4VciProtocolException) {
            call.respondOAuthError(e.status, e.error, e.description)
        } catch (_: SerializationException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid JSON body")
        } catch (e: IllegalArgumentException) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid decision")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling /api/issuer/authorize-decision", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }
}
