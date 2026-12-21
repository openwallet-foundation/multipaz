package org.multipaz.issuer.ktor

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.log
import io.ktor.server.plugins.origin
import io.ktor.server.request.receiveStream
import io.ktor.server.response.header
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.issuer.openid4vci.IssuerHttpRequest
import org.multipaz.issuer.openid4vci.IssuerHttpResponse
import org.multipaz.issuer.openid4vci.OpenId4VciException
import org.multipaz.issuer.openid4vci.OpenId4VciServer
import org.multipaz.issuer.openid4vci.parseFormUrlEncoded
import java.io.ByteArrayOutputStream
import java.net.URI

/**
 * Configuration for mounting [OpenId4VciServer] onto a Ktor [Route].
 *
 * @property maxBodyBytes Maximum allowed request body size in bytes for `/par`, `/token`, and `/credential`.
 * @property clientIpResolver Strategy extracting the client IP address from an [ApplicationCall].
 */
data class OpenId4VciKtorConfig(
    val maxBodyBytes: Int = DEFAULT_MAX_BODY_BYTES,
    val clientIpResolver: (ApplicationCall) -> String = { it.request.origin.remoteHost },
) {
    init {
        require(maxBodyBytes > 0) { "maxBodyBytes must be positive" }
    }

    companion object {
        /** Default request body cap (512 KiB). */
        const val DEFAULT_MAX_BODY_BYTES = 512 * 1024
    }
}

/**
 * Mounts OpenID4VCI well-known metadata and protocol endpoints for [server] onto this Ktor [Route].
 *
 * Route paths are derived automatically from [OpenId4VciServer.normalizedIssuerBaseUrl], supporting
 * both root-mounted issuers (such as `https://issuer.example.com`) and subpath-mounted issuers
 * (such as `https://tools.multipaz.org/issuer`). When [OpenId4VciServer.proofPolicyResolver] is
 * non-null, scoped `/p/{profile}` metadata and protocol routes are also registered.
 *
 * @param server Configured [OpenId4VciServer] engine.
 * @param config Optional body-limit and client-IP configuration.
 */
fun Route.configureOpenId4Vci(
    server: OpenId4VciServer,
    config: OpenId4VciKtorConfig = OpenId4VciKtorConfig(),
) {
    val basePath = URI(server.normalizedIssuerBaseUrl).rawPath.orEmpty().trimEnd('/')

    val serveIssuerMetadata: suspend (ApplicationCall, String?) -> Unit = { call, profile ->
        handleMetadataCall(call, "credential-issuer metadata") {
            server.buildCredentialIssuerMetadata(profile).toString()
        }
    }
    val serveOauthMetadata: suspend (ApplicationCall, String?) -> Unit = { call, profile ->
        handleMetadataCall(call, "oauth-authorization-server metadata") {
            server.buildOauthAuthorizationServerMetadata(profile).toString()
        }
    }

    // Well-known metadata (RFC 8414 / OpenID4VCI path-insertion plus subpath-prefixed aliases).
    get("/.well-known/openid-credential-issuer$basePath") { serveIssuerMetadata(call, null) }
    get("/.well-known/oauth-authorization-server$basePath") { serveOauthMetadata(call, null) }
    if (basePath.isNotEmpty()) {
        get("$basePath/.well-known/openid-credential-issuer") { serveIssuerMetadata(call, null) }
        get("$basePath/.well-known/oauth-authorization-server") { serveOauthMetadata(call, null) }
    }
    if (server.proofPolicyResolver != null) {
        get("/.well-known/openid-credential-issuer$basePath/p/{profile}") {
            serveIssuerMetadata(call, call.parameters["profile"])
        }
        get("$basePath/p/{profile}/.well-known/openid-credential-issuer") {
            serveIssuerMetadata(call, call.parameters["profile"])
        }
        get("/.well-known/oauth-authorization-server$basePath/p/{profile}") {
            serveOauthMetadata(call, call.parameters["profile"])
        }
        get("$basePath/p/{profile}/.well-known/oauth-authorization-server") {
            serveOauthMetadata(call, call.parameters["profile"])
        }
    }

    // Protocol endpoints.
    post("$basePath/challenge") {
        handleProtocolCall(call, "$basePath/challenge") { server.handleChallenge() }
    }
    post("$basePath/nonce") {
        handleProtocolCall(call, "$basePath/nonce") { server.handleNonce() }
    }
    post("$basePath/par") {
        handleProtocolCall(call, "$basePath/par") {
            server.handlePar(call.toIssuerFormRequest(config), profileSlug = null)
        }
    }
    post("$basePath/token") {
        handleProtocolCall(call, "$basePath/token") {
            server.handleToken(call.toIssuerFormRequest(config), profileSlug = null)
        }
    }
    post("$basePath/credential") {
        handleProtocolCall(call, "$basePath/credential") {
            server.handleCredential(call.toIssuerBodyRequest(config), profileSlug = null)
        }
    }
    if (server.proofPolicyResolver != null) {
        post("$basePath/p/{profile}/par") {
            handleProtocolCall(call, "$basePath/p/{profile}/par") {
                server.handlePar(call.toIssuerFormRequest(config), profileSlug = call.parameters["profile"])
            }
        }
        post("$basePath/p/{profile}/token") {
            handleProtocolCall(call, "$basePath/p/{profile}/token") {
                server.handleToken(call.toIssuerFormRequest(config), profileSlug = call.parameters["profile"])
            }
        }
        post("$basePath/p/{profile}/credential") {
            handleProtocolCall(call, "$basePath/p/{profile}/credential") {
                server.handleCredential(call.toIssuerBodyRequest(config), profileSlug = call.parameters["profile"])
            }
        }
    }
}

private suspend fun handleMetadataCall(
    call: ApplicationCall,
    label: String,
    block: suspend () -> String,
) {
    ensureCacheControl(call, "no-cache")
    try {
        call.respondText(block(), ContentType.Application.Json, HttpStatusCode.OK)
    } catch (e: OpenId4VciException) {
        call.respondOAuthException(e)
    } catch (e: IllegalArgumentException) {
        call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid request")
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        call.application.log.error("Error handling $label", e)
        call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
    }
}

private suspend fun handleProtocolCall(
    call: ApplicationCall,
    label: String,
    block: suspend () -> IssuerHttpResponse,
) {
    ensureCacheControl(call, "no-store")
    ensurePragmaNoCache(call)
    try {
        val resp = block()
        for ((k, v) in resp.headers) {
            call.response.header(k, v)
        }
        call.respondBytes(
            bytes = resp.body.toByteArray(),
            contentType = ContentType.parse(resp.contentType),
            status = HttpStatusCode.fromValue(resp.statusCode),
        )
    } catch (e: OpenId4VciException) {
        call.respondOAuthException(e)
    } catch (e: IllegalArgumentException) {
        call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", e.message ?: "Invalid request")
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        call.application.log.error("Error handling $label", e)
        call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
    }
}

private suspend fun ApplicationCall.toIssuerFormRequest(config: OpenId4VciKtorConfig): IssuerHttpRequest {
    val bodyText = readBoundedBodyUtf8(config.maxBodyBytes)
    return IssuerHttpRequest(
        method = request.local.method.value,
        headers = extractHeaders(),
        body = bodyText,
        formParameters = parseFormUrlEncoded(bodyText),
        clientIp = config.clientIpResolver(this),
    )
}

private suspend fun ApplicationCall.toIssuerBodyRequest(config: OpenId4VciKtorConfig): IssuerHttpRequest =
    IssuerHttpRequest(
        method = request.local.method.value,
        headers = extractHeaders(),
        body = readBoundedBodyUtf8(config.maxBodyBytes),
        clientIp = config.clientIpResolver(this),
    )

private fun ApplicationCall.extractHeaders(): Map<String, List<String>> =
    request.headers.names().associateWith { request.headers.getAll(it).orEmpty() }

private suspend fun ApplicationCall.readBoundedBodyUtf8(maxBytes: Int): String {
    val contentLength = request.headers[HttpHeaders.ContentLength]?.toLongOrNull()
    if (contentLength != null) {
        if (contentLength < 0L) {
            throw OpenId4VciException(400, "invalid_request", "Invalid Content-Length header")
        }
        if (contentLength > maxBytes.toLong()) {
            throw OpenId4VciException(413, "invalid_request", "Request body too large")
        }
    }
    val bytes = withContext(Dispatchers.IO) {
        receiveStream().use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read == -1) break
                if (out.size().toLong() + read.toLong() > maxBytes.toLong()) {
                    throw OpenId4VciException(413, "invalid_request", "Request body too large")
                }
                out.write(buf, 0, read)
            }
            out.toByteArray()
        }
    }
    return bytes.decodeToString()
}

private fun ensureCacheControl(call: ApplicationCall, value: String) {
    if (call.response.headers[HttpHeaders.CacheControl] == null) {
        call.response.header(HttpHeaders.CacheControl, value)
    }
}

private fun ensurePragmaNoCache(call: ApplicationCall) {
    if (call.response.headers[HttpHeaders.Pragma] == null) {
        call.response.header(HttpHeaders.Pragma, "no-cache")
    }
}

private suspend fun ApplicationCall.respondOAuthException(e: OpenId4VciException) {
    for ((k, v) in e.headers) {
        response.header(k, v)
    }
    respondOAuthError(HttpStatusCode.fromValue(e.statusCode), e.error, e.errorDescription)
}

internal suspend fun ApplicationCall.respondOAuthError(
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
