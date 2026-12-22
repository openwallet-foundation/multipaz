@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.install
import io.ktor.server.application.log
import io.ktor.server.application.pluginOrNull
import io.ktor.server.engine.embeddedServer
import io.ktor.server.http.content.singlePageApplication
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.origin
import io.ktor.server.request.contentType
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.uri
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.unsafe.UnsafeByteStringApi
import kotlinx.io.bytestring.unsafe.UnsafeByteStringOperations
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Cbor
import org.multipaz.cose.CoseKey
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore
import org.multipaz.tools.server.admin.AdminAuthService
import org.multipaz.tools.server.admin.configureAdminEndpoints
import org.multipaz.tools.server.issuer.IssuedCredentialStore
import org.multipaz.tools.server.issuer.IssuerKeyService
import org.multipaz.tools.server.issuer.OpenId4VciService
import org.multipaz.tools.server.issuer.SystemOfRecordStore
import org.multipaz.tools.server.issuer.TrustedWalletStore
import org.multipaz.tools.server.issuer.configureIssuerEndpoints
import org.multipaz.tools.server.issuer.ensureBouncyCastleProviderRegistered
import org.multipaz.tools.server.issuer.openIssuerDatabase
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.io.ByteArrayOutputStream

@Serializable
data class ShortenRequest(val path: String)

@Serializable
data class ShortenResponse(val shortCode: String)

@Serializable
data class ErrorResponse(val error: String)

internal const val MAX_SHORTEN_BODY_BYTES = 300 * 1024
internal const val MAX_ANNEX_A_REPLY_JSON_BYTES = 1024 * 1024
private const val MAX_ENCODED_KEY_LENGTH = 16_384

private const val CONTENT_SECURITY_POLICY =
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; " +
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
        "font-src 'self' https://fonts.gstatic.com; " +
        "img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; " +
        "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"

private fun isOAuthRedirectPath(path: String): Boolean =
    path == "/redirect" ||
        path.startsWith("/redirect/") ||
        path == "/landing" ||
        path.startsWith("/landing/") ||
        path == "/issuer/authorize" ||
        path == "/api/issuer/authorize-session"

private const val APP_LINK_FALLBACK_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Multipaz App Link Redirect</title>
</head>
<body>
  <main>
    <h1>Multipaz App Link Redirect</h1>
    <p>This endpoint is an OAuth / OpenID4VCI App Link and Universal Link target for Multipaz TestApp.</p>
    <p>If your browser opened this page instead of returning to the app, verify that App Links (Android) or Associated Domains (iOS) are configured for your signing key and host.</p>
  </main>
</body>
</html>
"""

private val SecurityHeaders = createApplicationPlugin("SecurityHeaders") {
    onCall { call ->
        call.response.headers.append("X-Content-Type-Options", "nosniff")
        call.response.headers.append("X-Frame-Options", "DENY")
        call.response.headers.append("Referrer-Policy", "no-referrer")
        call.response.headers.append("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        val requestPath = call.request.path()
        if (requestPath == "/healthz" ||
            requestPath.startsWith("/api/annex-a/") ||
            requestPath.startsWith("/api/openid4vp/") ||
            requestPath.startsWith("/api/admin/") ||
            requestPath == "/api/issuer/authorize-session" ||
            requestPath == "/api/issuer/authorize-decision" ||
            requestPath == "/api/issuer/preauthorized-offer" ||
            requestPath == "/api/issuer/preview-image" ||
            requestPath == "/api/issuer/card-art-preview" ||
            requestPath == "/api/issuer/mpzpass" ||
            requestPath.startsWith("/issuer/mpzpass/") ||
            requestPath == "/issuer/challenge" ||
            requestPath == "/issuer/par" ||
            requestPath == "/issuer/token" ||
            requestPath == "/issuer/nonce" ||
            requestPath == "/issuer/credential" ||
            (requestPath.startsWith("/issuer/p/") &&
                (requestPath.endsWith("/par") ||
                    requestPath.endsWith("/token") ||
                    requestPath.endsWith("/credential"))) ||
            requestPath == "/api/verifier/certify-keys" ||
            requestPath == "/api/verifier/revocation-fetch" ||
            requestPath == "/api/wallet/http-relay" ||
            isOAuthRedirectPath(requestPath)
        ) {
            call.response.headers.append(HttpHeaders.CacheControl, "no-store")
            call.response.headers.append(HttpHeaders.Pragma, "no-cache")
        } else if (
            requestPath == "/api/verifier/trusted-issuers" ||
            requestPath == "/api/verifier/reader-roots" ||
            requestPath.startsWith("/verifier/reader-root/") ||
            requestPath.startsWith("/.well-known/openid-credential-issuer") ||
            requestPath.startsWith("/.well-known/oauth-authorization-server") ||
            requestPath.startsWith("/issuer/p/") &&
                (requestPath.endsWith("/.well-known/openid-credential-issuer") ||
                    requestPath.endsWith("/.well-known/oauth-authorization-server")) ||
            requestPath == "/issuer/iaca.pem" ||
            requestPath == "/issuer/iaca.der" ||
            requestPath == "/issuer/signing_certificate" ||
            requestPath.startsWith("/issuer/status-list/") ||
            requestPath.startsWith("/issuer/identifier-list/") ||
            (!requestPath.startsWith("/api/") && !requestPath.startsWith("/s/"))
        ) {
            call.response.headers.append(HttpHeaders.CacheControl, "no-cache")
        }
    }
}

private fun Application.installCommonPlugins() {
    if (pluginOrNull(CallLogging) == null) {
        install(CallLogging) {
            format { call ->
                val status = call.response.status()
                val method = call.request.httpMethod.value
                val path = call.request.path()
                // Strip query strings on OAuth redirect routes and redact ephemeral .mpzpass bearer tokens.
                val target = when {
                    path.startsWith("/issuer/mpzpass/") -> "/issuer/mpzpass/<redacted>"
                    isOAuthRedirectPath(path) -> path
                    else -> call.request.uri
                }
                "$status: $method - $target"
            }
        }
    }
    if (pluginOrNull(SecurityHeaders) == null) {
        install(SecurityHeaders)
    }
}

private val ContentTypeCbor = ContentType("application", "cbor")
private val ContentTypePem = ContentType("application", "x-pem-file")
private val ContentTypePkixCert = ContentType("application", "pkix-cert")

internal sealed interface BoundedBodyResult {
    data class Ok(val bytes: ByteString) : BoundedBodyResult
    data class Error(val status: HttpStatusCode, val message: String) : BoundedBodyResult
}

internal suspend fun readBoundedBody(call: ApplicationCall, maxBytes: Int): BoundedBodyResult {
    val contentLength = call.request.headers[HttpHeaders.ContentLength]?.toLongOrNull()
    if (contentLength != null) {
        if (contentLength < 0L) {
            return BoundedBodyResult.Error(HttpStatusCode.BadRequest, "Invalid Content-Length header")
        }
        if (contentLength > maxBytes) {
            return BoundedBodyResult.Error(HttpStatusCode.PayloadTooLarge, "Request body too large")
        }
    }

    val channel = call.receiveChannel()
    val buffer = ByteArray(8192)
    val bodyOut = ByteArrayOutputStream()
    while (!channel.isClosedForRead) {
        val read = channel.readAvailable(buffer, 0, buffer.size)
        if (read == -1) {
            break
        }
        if (read > 0) {
            if (bodyOut.size() + read > maxBytes) {
                return BoundedBodyResult.Error(HttpStatusCode.PayloadTooLarge, "Request body too large")
            }
            bodyOut.write(buffer, 0, read)
        }
    }
    @OptIn(UnsafeByteStringApi::class)
    return BoundedBodyResult.Ok(UnsafeByteStringOperations.wrapUnsafe(bodyOut.toByteArray()))
}

private suspend fun ApplicationCall.respondJsonError(status: HttpStatusCode, message: String) {
    respondText(
        Json.encodeToString(ErrorResponse.serializer(), ErrorResponse(message)),
        ContentType.Application.Json,
        status,
    )
}

internal fun parseTrustedProxies(raw: String?): Set<String> {
    if (raw.isNullOrBlank()) {
        return emptySet()
    }
    return raw.split(",")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .toSet()
}

internal fun resolveClientIp(
    remoteHost: String,
    xForwardedFor: String?,
    trustedProxies: Set<String>
): String {
    if (remoteHost !in trustedProxies || xForwardedFor.isNullOrBlank()) {
        return remoteHost
    }
    val forwarded = xForwardedFor.split(",")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    for (i in forwarded.indices.reversed()) {
        val candidate = forwarded[i]
        if (candidate !in trustedProxies) {
            return candidate
        }
    }
    return remoteHost
}

private fun extractBearerToken(call: ApplicationCall): String? {
    val header = call.request.headers[HttpHeaders.Authorization] ?: return null
    val prefix = "Bearer "
    return if (header.startsWith(prefix, ignoreCase = true)) {
        header.substring(prefix.length).trim()
    } else {
        null
    }
}

private fun Route.configureShortLinkEndpoints(
    store: ShortLinkStore,
    trustedProxies: Set<String>,
) {
    post("/api/shorten") {
        try {
            val bodyBytes = when (val res = readBoundedBody(call, MAX_SHORTEN_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondJsonError(res.status, res.message)
                    return@post
                }
            }

            val bodyText = bodyBytes.decodeToString()
            val jsonElement = Json.parseToJsonElement(bodyText)
            val jsonObject = jsonElement as? JsonObject
                ?: throw IllegalArgumentException("Expected JSON object")
            val pathPrimitive = jsonObject["path"] as? JsonPrimitive
            if (pathPrimitive == null || !pathPrimitive.isString || pathPrimitive.content.isEmpty()) {
                call.respondJsonError(HttpStatusCode.BadRequest, "Missing 'path' parameter")
                return@post
            }
            val path = pathPrimitive.content

            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )

            val code = store.createShortLink(path, clientIp)
            call.respondText(
                Json.encodeToString(ShortenResponse.serializer(), ShortenResponse(code)),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: RateLimitExceededException) {
            call.respondJsonError(HttpStatusCode.TooManyRequests, e.message ?: "Rate limit exceeded")
        } catch (e: SerializationException) {
            call.respondJsonError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondJsonError(HttpStatusCode.BadRequest, e.message ?: "Invalid request")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error handling /api/shorten", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    get("/s/{code}") {
        val code = call.parameters["code"]
        val record = code?.let { store.getShortLink(it) }
        if (record != null && ShortLinkStore.isValidShortLinkPath(record.path)) {
            call.respondRedirect(record.path)
        } else {
            call.respondRedirect("/")
        }
    }
}

private fun Route.configureReaderCaEndpoints(
    readerCaService: ReaderCaService,
    trustedProxies: Set<String>,
) {
    get("/verifier/reader-root/{fileName}") {
        val fileName = call.parameters["fileName"] ?: ""
        val (profileId, isPem) = when {
            fileName.endsWith(".pem") -> fileName.removeSuffix(".pem") to true
            fileName.endsWith(".der") -> fileName.removeSuffix(".der") to false
            else -> {
                call.respondJsonError(HttpStatusCode.NotFound, "Reader root file not found")
                return@get
            }
        }
        val profile = ReaderRootProfile.fromId(profileId)
        if (profile == null) {
            call.respondJsonError(HttpStatusCode.NotFound, "Unknown reader root profile '$profileId'")
            return@get
        }
        val cert = readerCaService.getRootCert(profile)
        val ext = if (isPem) "pem" else "der"
        call.response.header(
            HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment
                .withParameter(
                    ContentDisposition.Parameters.FileName,
                    "multipaz-tools-reader-root-${profile.id}.$ext"
                )
                .toString()
        )
        if (isPem) {
            call.respondText(cert.toPem(), ContentTypePem, HttpStatusCode.OK)
        } else {
            call.respondBytes(cert.encoded.toByteArray(), ContentTypePkixCert, HttpStatusCode.OK)
        }
    }

    get("/api/verifier/reader-roots") {
        val summaries = readerCaService.getRootsSummary()
        call.respondText(
            Json.encodeToString(ListSerializer(ReaderRootSummary.serializer()), summaries),
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }

    post("/api/verifier/certify-keys") {
        try {
            val bodyBytes = when (val res = readBoundedBody(call, ReaderCaService.MAX_CERTIFY_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondJsonError(res.status, res.message)
                    return@post
                }
            }
            val req = Json.decodeFromString(CertifyKeysRequest.serializer(), bodyBytes.decodeToString())
            val profile = ReaderRootProfile.fromId(req.profile)
                ?: throw IllegalArgumentException("Unknown reader root profile '${req.profile}'")
            if (req.publicKeys.isEmpty()) {
                throw IllegalArgumentException("At least one public key is required")
            }
            if (req.publicKeys.size > ReaderCaService.MAX_BATCH_SIZE) {
                throw IllegalArgumentException(
                    "Too many public keys in batch (max ${ReaderCaService.MAX_BATCH_SIZE})"
                )
            }
            req.publicKeys.forEachIndexed { idx, encoded ->
                if (encoded.length > MAX_ENCODED_KEY_LENGTH) {
                    throw IllegalArgumentException("Encoded public key at index $idx exceeds maximum length")
                }
            }
            val publicKeys = req.publicKeys.mapIndexed { idx, encoded ->
                try {
                    CoseKey.fromDataItem(Cbor.decode(encoded.trim().fromBase64Url())).publicKey
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalArgumentException("Malformed COSE public key at index $idx", e)
                }
            }
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            val chains = readerCaService.certifyKeys(profile, publicKeys, clientIp)
            val resp = CertifyKeysResponse(
                profile = profile.id,
                certChains = chains.map { chain ->
                    chain.certificates.map { cert -> cert.encoded.toBase64Url() }
                },
            )
            call.respondText(
                Json.encodeToString(CertifyKeysResponse.serializer(), resp),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: RateLimitExceededException) {
            call.respondJsonError(HttpStatusCode.TooManyRequests, e.message ?: "Rate limit exceeded")
        } catch (e: SerializationException) {
            call.respondJsonError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondJsonError(HttpStatusCode.BadRequest, e.message ?: "Invalid request")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error handling /api/verifier/certify-keys", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }
}

private fun Route.configureAnnexARelayEndpoints(
    annexARelayService: AnnexARelayService,
    trustedProxies: Set<String>,
) {
    post("/api/annex-a/sessions") {
        try {
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            val session = annexARelayService.createSession(clientIp)
            call.respondText(
                Json.encodeToString(CreateAnnexASessionResponse.serializer(), session),
                ContentType.Application.Json,
                HttpStatusCode.Created,
            )
        } catch (e: RateLimitExceededException) {
            call.respondJsonError(HttpStatusCode.TooManyRequests, e.message ?: "Rate limit exceeded")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error creating Annex A session", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    get("/api/annex-a/sessions/{id}/poll") {
        try {
            val sessionId = call.parameters["id"]
                ?: throw AnnexARelayException(HttpStatusCode.BadRequest, "Missing session id")
            val token = extractBearerToken(call)
            val message = annexARelayService.pollForWalletMessage(sessionId, token)
            if (message == null) {
                call.respond(HttpStatusCode.NoContent)
            } else {
                call.respondText(
                    Json.encodeToString(AnnexAWalletMessageResponse.serializer(), message),
                    ContentType.Application.Json,
                    HttpStatusCode.OK,
                )
            }
        } catch (e: AnnexARelayException) {
            call.respondJsonError(e.status, e.message)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error polling Annex A session", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    post("/api/annex-a/sessions/{id}/reply") {
        try {
            val sessionId = call.parameters["id"]
                ?: throw AnnexARelayException(HttpStatusCode.BadRequest, "Missing session id")
            val token = extractBearerToken(call)
            annexARelayService.authorizeReplyRequest(sessionId, token)
            val bodyBytes = when (val res = readBoundedBody(call, MAX_ANNEX_A_REPLY_JSON_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondJsonError(res.status, res.message)
                    return@post
                }
            }
            val req = Json.decodeFromString(AnnexAReplyRequest.serializer(), bodyBytes.decodeToString())
            val payloadBytes = annexARelayService.decodeReplyPayload(req.payloadBase64Url)
            annexARelayService.submitBrowserReply(sessionId, token, req.step, payloadBytes)
            call.respond(HttpStatusCode.NoContent)
        } catch (e: AnnexARelayException) {
            call.respondJsonError(e.status, e.message)
        } catch (e: SerializationException) {
            call.respondJsonError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondJsonError(HttpStatusCode.BadRequest, e.message ?: "Invalid request")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error submitting Annex A reply", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    delete("/api/annex-a/sessions/{id}") {
        try {
            val sessionId = call.parameters["id"]
                ?: throw AnnexARelayException(HttpStatusCode.BadRequest, "Missing session id")
            val token = extractBearerToken(call)
            annexARelayService.deleteSession(sessionId, token)
            call.respond(HttpStatusCode.NoContent)
        } catch (e: AnnexARelayException) {
            call.respondJsonError(e.status, e.message)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error deleting Annex A session", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    post("/api/annex-a/s/{id}") {
        try {
            val sessionId = call.parameters["id"]
                ?: throw AnnexARelayException(HttpStatusCode.BadRequest, "Missing session id")
            val reservation = annexARelayService.reserveWalletPost(sessionId)
            val replyBytes = try {
                val bodyBytes = when (val res = readBoundedBody(call, reservation.maxBodyBytes)) {
                    is BoundedBodyResult.Ok -> res.bytes
                    is BoundedBodyResult.Error -> {
                        call.respondJsonError(res.status, res.message)
                        return@post
                    }
                }
                annexARelayService.completeWalletPost(reservation, bodyBytes.toByteArray())
            } finally {
                annexARelayService.releaseWalletPostReservation(reservation)
            }
            call.respondBytes(replyBytes, ContentTypeCbor, HttpStatusCode.OK)
        } catch (e: AnnexARelayException) {
            call.respondJsonError(e.status, e.message)
        } catch (e: IllegalArgumentException) {
            call.respondJsonError(HttpStatusCode.BadRequest, e.message ?: "Invalid request")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error relaying wallet Annex A message", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }
}

internal fun Application.configureShortLinkRouting(
    store: ShortLinkStore,
    trustedProxies: Set<String> = parseTrustedProxies(System.getenv("TRUSTED_PROXIES")),
    enableSpaStatic: Boolean = true,
) {
    installCommonPlugins()
    routing {
        configureShortLinkEndpoints(store = store, trustedProxies = trustedProxies)
        if (enableSpaStatic) {
            singlePageApplication {
                useResources = true
                filesPath = "static"
                defaultPage = "index.html"
            }
        }
    }
}

internal fun Application.configureReaderCaRouting(
    readerCaService: ReaderCaService,
    trustedProxies: Set<String> = parseTrustedProxies(System.getenv("TRUSTED_PROXIES")),
) {
    installCommonPlugins()
    routing {
        configureReaderCaEndpoints(readerCaService = readerCaService, trustedProxies = trustedProxies)
    }
}

internal fun Application.configureAnnexARelayRouting(
    annexARelayService: AnnexARelayService,
    trustedProxies: Set<String> = parseTrustedProxies(System.getenv("TRUSTED_PROXIES")),
) {
    installCommonPlugins()
    routing {
        configureAnnexARelayEndpoints(annexARelayService = annexARelayService, trustedProxies = trustedProxies)
    }
}

internal fun Application.configureTrustedIssuersRouting(
    trustedIssuersService: TrustedIssuersService,
) {
    installCommonPlugins()
    routing {
        configureTrustedIssuersEndpoints(trustedIssuersService = trustedIssuersService)
    }
}

internal fun Application.configureAppLinksRouting(
    appLinksService: AppLinksService,
) {
    installCommonPlugins()
    routing {
        configureAppLinksEndpoints(appLinksService = appLinksService)
    }
}

private fun Route.configureAppLinksEndpoints(
    appLinksService: AppLinksService,
) {
    get("/.well-known/assetlinks.json") {
        call.respondText(
            appLinksService.assetLinksJson,
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }
    get("/.well-known/apple-app-site-association") {
        call.respondText(
            appLinksService.appleAppSiteAssociationJson,
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }
    get("/redirect") {
        call.respondText(APP_LINK_FALLBACK_HTML, ContentType.Text.Html, HttpStatusCode.OK)
    }
    get("/redirect/{...}") {
        call.respondText(APP_LINK_FALLBACK_HTML, ContentType.Text.Html, HttpStatusCode.OK)
    }
    get("/landing") {
        call.respondText(APP_LINK_FALLBACK_HTML, ContentType.Text.Html, HttpStatusCode.OK)
    }
    get("/landing/{...}") {
        call.respondText(APP_LINK_FALLBACK_HTML, ContentType.Text.Html, HttpStatusCode.OK)
    }
}

internal fun Route.configureTrustedIssuersEndpoints(
    trustedIssuersService: TrustedIssuersService,
) {
    get("/api/verifier/trusted-issuers") {
        call.respondText(
            Json.encodeToString(TrustedIssuersResponse.serializer(), trustedIssuersService.getResponse()),
            ContentType.Application.Json,
            HttpStatusCode.OK,
        )
    }
}

internal suspend fun requireJsonContentType(call: ApplicationCall): Boolean {
    if (!call.request.contentType().match(ContentType.Application.Json)) {
        call.respondJsonError(
            HttpStatusCode.UnsupportedMediaType,
            "Content-Type must be application/json",
        )
        return false
    }
    return true
}

private fun Route.configureRevocationProxyEndpoints(
    revocationProxyService: RevocationProxyService,
    trustedProxies: Set<String>,
) {
    post("/api/verifier/revocation-fetch") {
        if (!requireJsonContentType(call)) return@post
        try {
            val bodyBytes = when (val res = readBoundedBody(call, RevocationProxyService.MAX_REQUEST_BODY_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondJsonError(res.status, res.message)
                    return@post
                }
            }
            val req = Json.decodeFromString(RevocationFetchRequest.serializer(), bodyBytes.decodeToString())
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            val result = revocationProxyService.fetch(req, clientIp)
            call.respondText(
                Json.encodeToString(RevocationFetchResponse.serializer(), result),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: RateLimitExceededException) {
            call.respondJsonError(HttpStatusCode.TooManyRequests, e.message ?: "Rate limit exceeded")
        } catch (_: SerializationException) {
            call.respondJsonError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondJsonError(HttpStatusCode.BadRequest, e.message ?: "Invalid revocation fetch request")
        } catch (e: RevocationUpstreamException) {
            call.respondJsonError(e.statusCode, e.message ?: "Upstream revocation fetch failed")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error handling /api/verifier/revocation-fetch", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }
}

private fun Route.configureWalletHttpRelayEndpoints(
    walletHttpRelayService: WalletHttpRelayService,
    trustedProxies: Set<String>,
) {
    post("/api/wallet/http-relay") {
        if (!requireJsonContentType(call)) return@post
        try {
            val bodyBytes = when (val res = readBoundedBody(call, WalletHttpRelayService.MAX_REQUEST_JSON_BYTES)) {
                is BoundedBodyResult.Ok -> res.bytes
                is BoundedBodyResult.Error -> {
                    call.respondJsonError(res.status, res.message)
                    return@post
                }
            }
            val req = Json.decodeFromString(WalletHttpRelayRequest.serializer(), bodyBytes.decodeToString())
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            val result = walletHttpRelayService.relay(req, clientIp)
            call.respondText(
                Json.encodeToString(WalletHttpRelayResponse.serializer(), result),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        } catch (e: RateLimitExceededException) {
            call.respondJsonError(HttpStatusCode.TooManyRequests, e.message ?: "Rate limit exceeded")
        } catch (_: SerializationException) {
            call.respondJsonError(HttpStatusCode.BadRequest, "Invalid JSON request body")
        } catch (e: IllegalArgumentException) {
            call.respondJsonError(HttpStatusCode.BadRequest, e.message ?: "Invalid wallet relay request")
        } catch (e: WalletHttpRelayUpstreamException) {
            call.respondJsonError(e.statusCode, e.message ?: "Upstream verifier request failed")
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            call.application.log.error("Error handling /api/wallet/http-relay", e)
            call.respondJsonError(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }
}

internal fun Application.configureToolsRouting(
    store: ShortLinkStore,
    readerCaService: ReaderCaService,
    annexARelayService: AnnexARelayService,
    openId4VpRelayService: OpenId4VpRelayService = OpenId4VpRelayService(),
    trustedProxies: Set<String> = parseTrustedProxies(System.getenv("TRUSTED_PROXIES")),
    enableSpaStatic: Boolean = true,
    trustedIssuersService: TrustedIssuersService? = null,
    appLinksService: AppLinksService = AppLinksService.createDefault(),
    revocationProxyService: RevocationProxyService = RevocationProxyService(),
    walletHttpRelayService: WalletHttpRelayService = WalletHttpRelayService(),
    openId4VciService: OpenId4VciService? = null,
    adminAuthService: AdminAuthService? = null,
    buildInfo: BuildInfo = BuildInfo.load(),
) {
    installCommonPlugins()
    routing {
        get("/healthz") {
            call.respondText(
                Json.encodeToString(
                    HealthResponse.serializer(),
                    HealthResponse(
                        status = "ok",
                        version = buildInfo.version,
                        gitSha = buildInfo.gitSha,
                        builtAt = buildInfo.builtAt,
                    ),
                ),
                ContentType.Application.Json,
                HttpStatusCode.OK,
            )
        }
        configureAppLinksEndpoints(appLinksService = appLinksService)
        configureShortLinkEndpoints(store = store, trustedProxies = trustedProxies)
        configureReaderCaEndpoints(readerCaService = readerCaService, trustedProxies = trustedProxies)
        configureAnnexARelayEndpoints(annexARelayService = annexARelayService, trustedProxies = trustedProxies)
        configureOpenId4VpRelayEndpoints(relayService = openId4VpRelayService, trustedProxies = trustedProxies)
        configureRevocationProxyEndpoints(
            revocationProxyService = revocationProxyService,
            trustedProxies = trustedProxies,
        )
        configureWalletHttpRelayEndpoints(
            walletHttpRelayService = walletHttpRelayService,
            trustedProxies = trustedProxies,
        )
        trustedIssuersService?.let {
            configureTrustedIssuersEndpoints(trustedIssuersService = it)
        }
        openId4VciService?.let {
            configureIssuerEndpoints(service = it, trustedProxies = trustedProxies)
        }
        if (openId4VciService != null && adminAuthService != null) {
            configureAdminEndpoints(
                authService = adminAuthService,
                walletStore = openId4VciService.walletStore,
                systemOfRecordStore = openId4VciService.systemOfRecordStore,
                trustedProxies = trustedProxies,
                issuedCredentialStore = openId4VciService.issuedCredentialStore,
                sessionStore = openId4VciService.sessionStore,
                registry = openId4VciService.registry,
                issuerBaseUrl = openId4VciService.issuerBaseUrl,
                mpzPassArtifactStore = openId4VciService.mpzPassArtifactStore,
            )
        }
        if (enableSpaStatic) {
            singlePageApplication {
                useResources = true
                filesPath = "static"
                defaultPage = "index.html"
            }
        }
    }
}

internal fun parseBindHost(rawHost: String?): String =
    rawHost?.trim()?.takeIf { it.isNotEmpty() } ?: "0.0.0.0"

internal fun parseBindPort(rawPort: String?): Int {
    val trimmed = rawPort?.trim()?.takeIf { it.isNotEmpty() } ?: return 8012
    val parsed = trimmed.toIntOrNull()
        ?: throw IllegalArgumentException("Invalid PORT value '$trimmed': expected integer in 1..65535")
    require(parsed in 1..65535) {
        "Invalid PORT value '$trimmed': must be in 1..65535"
    }
    return parsed
}

object Main {
    @JvmStatic
    fun main(args: Array<String>) {
        ensureBouncyCastleProviderRegistered()
        val host = parseBindHost(System.getenv("HOST"))
        val port = parseBindPort(System.getenv("PORT"))
        val buildInfo = BuildInfo.load()
        println("Starting multipaz-tools server (${buildInfo.version}, sha=${buildInfo.gitSha}) on $host:$port...")
        val issuerBaseUrl = System.getenv("ISSUER_BASE_URL")?.trim()?.takeIf { it.isNotEmpty() }
            ?: "https://tools.multipaz.org/issuer"
        val (store, readerCaService, baseTrustedIssuersService, issuerKeyService, walletStore, sorStore, sessionStore, issuedCredentialStore) =
            runBlocking {
                val issuerStorage = openIssuerDatabase()
                val keys = IssuerKeyService.create(storage = issuerStorage, issuerBaseUrl = issuerBaseUrl)
                val wallets = TrustedWalletStore.create(storage = issuerStorage)
                val sor = SystemOfRecordStore.create(storage = issuerStorage)
                val sessions = IssuanceSessionStore.create(storage = issuerStorage)
                val issued = IssuedCredentialStore.create(storage = issuerStorage)
                ServerDeps(
                    store = ShortLinkStore.createDefault(),
                    readerCaService = ReaderCaService.createDefault(),
                    trustedIssuersService = TrustedIssuersService.createDefault(),
                    issuerKeyService = keys,
                    walletStore = wallets,
                    sorStore = sor,
                    sessionStore = sessions,
                    issuedCredentialStore = issued,
                )
            }
        val trustedIssuersService = baseTrustedIssuersService.withAdditionalEntries(
            issuerKeyService.toTrustedIssuerEntryDtos()
        )
        val openId4VciService = OpenId4VciService(
            issuerBaseUrl = issuerBaseUrl,
            keyService = issuerKeyService,
            walletStore = walletStore,
            systemOfRecordStore = sorStore,
            sessionStore = sessionStore,
            nonceStore = IssuerNonceStore(),
            issuedCredentialStore = issuedCredentialStore,
        )
        val adminAuthService = AdminAuthService(
            keyService = issuerKeyService,
            adminPassword = System.getenv("ADMIN_PASSWORD"),
            trustedProxies = parseTrustedProxies(System.getenv("TRUSTED_PROXIES")),
        )
        Runtime.getRuntime().addShutdownHook(Thread {
            adminAuthService.close()
            issuerKeyService.close()
        })
        if (adminAuthService.isEnabled) {
            println("Server Admin (/admin) enabled.")
        } else {
            println("Server Admin (/admin) disabled: ADMIN_PASSWORD is not configured.")
        }
        val appLinksService = AppLinksService.createDefault()
        val annexARelayService = AnnexARelayService()
        val openId4VpRelayService = OpenId4VpRelayService()
        val revocationProxyService = RevocationProxyService()
        val walletHttpRelayService = WalletHttpRelayService()

        val server = embeddedServer(Netty, port = port, host = host) {
            configureToolsRouting(
                store = store,
                readerCaService = readerCaService,
                annexARelayService = annexARelayService,
                openId4VpRelayService = openId4VpRelayService,
                trustedIssuersService = trustedIssuersService,
                appLinksService = appLinksService,
                revocationProxyService = revocationProxyService,
                walletHttpRelayService = walletHttpRelayService,
                openId4VciService = openId4VciService,
                adminAuthService = adminAuthService,
                buildInfo = buildInfo,
            )
        }
        server.start(wait = true)
    }

    private data class ServerDeps(
        val store: ShortLinkStore,
        val readerCaService: ReaderCaService,
        val trustedIssuersService: TrustedIssuersService,
        val issuerKeyService: IssuerKeyService,
        val walletStore: TrustedWalletStore,
        val sorStore: SystemOfRecordStore,
        val sessionStore: IssuanceSessionStore,
        val issuedCredentialStore: IssuedCredentialStore,
    )
}
