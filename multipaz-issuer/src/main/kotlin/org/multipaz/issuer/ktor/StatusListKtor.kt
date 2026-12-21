package org.multipaz.issuer.ktor

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.log
import io.ktor.server.plugins.origin
import io.ktor.server.response.header
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.coroutines.CancellationException
import org.multipaz.issuer.statuslist.StatusListHttpResult
import org.multipaz.issuer.statuslist.StatusListService

/**
 * Configuration for mounting [StatusListService] onto a Ktor [Route].
 *
 * @property clientIpResolver Strategy extracting the client IP address from an [ApplicationCall].
 * @property rateLimiter Optional suspending rate limiter returning `false` to reject with HTTP 429.
 * @property groupKeyValidator Optional predicate validating `{group}` path segments on aggregation manifests.
 */
data class StatusListKtorConfig(
    val clientIpResolver: (ApplicationCall) -> String = { it.request.origin.remoteHost },
    val rateLimiter: (suspend (clientIp: String) -> Boolean)? = null,
    val groupKeyValidator: ((String) -> Boolean)? = null,
)

private val SAFE_LIST_ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,80}$")

/**
 * Mounts IETF Token Status List and revocation aggregation endpoints for [service] onto this Ktor
 * [Route].
 *
 * Registers:
 * - `GET {basePath}/status-list/aggregation/{group}`
 * - `GET {basePath}/status-list/{listId}`
 *
 * @param service [StatusListService] instance serving signed CWT/JWT status lists.
 * @param basePath Optional URL path prefix (for example `""` or `"/issuer"`).
 * @param config Optional client-IP, rate-limit, and group-validation configuration.
 */
fun Route.configureStatusLists(
    service: StatusListService,
    basePath: String = "",
    config: StatusListKtorConfig = StatusListKtorConfig(),
) {
    val prefix = basePath.trimEnd('/')

    get("$prefix/status-list/aggregation/{group}") {
        if (config.rateLimiter != null) {
            val clientIp = config.clientIpResolver(call)
            if (!config.rateLimiter.invoke(clientIp)) {
                call.respondOAuthError(
                    HttpStatusCode.TooManyRequests,
                    "rate_limit_exceeded",
                    "Too many status list requests. Try again later.",
                )
                return@get
            }
        }
        val groupKey = call.parameters["group"].orEmpty().trim()
        if (!SAFE_LIST_ID_REGEX.matches(groupKey) ||
            (config.groupKeyValidator != null && !config.groupKeyValidator.invoke(groupKey))
        ) {
            call.respondOAuthError(HttpStatusCode.NotFound, "not_found", "Unknown status list group '$groupKey'")
            return@get
        }
        try {
            if (call.response.headers[HttpHeaders.CacheControl] == null) {
                call.response.header(HttpHeaders.CacheControl, "no-cache")
            }
            val manifest = service.buildAggregationManifestJson(groupKey)
            call.respondText(manifest, ContentType.Application.Json, HttpStatusCode.OK)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling status-list aggregation manifest", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }

    get("$prefix/status-list/{listId}") {
        if (config.rateLimiter != null) {
            val clientIp = config.clientIpResolver(call)
            if (!config.rateLimiter.invoke(clientIp)) {
                call.respondOAuthError(
                    HttpStatusCode.TooManyRequests,
                    "rate_limit_exceeded",
                    "Too many status list requests. Try again later.",
                )
                return@get
            }
        }
        val listId = call.parameters["listId"].orEmpty()
        if (!SAFE_LIST_ID_REGEX.matches(listId)) {
            call.respondOAuthError(HttpStatusCode.BadRequest, "invalid_request", "Invalid status list id")
            return@get
        }
        try {
            when (val result = service.getStatusList(
                listId = listId,
                acceptHeader = call.request.headers[HttpHeaders.Accept],
                ifNoneMatchHeader = call.request.headers[HttpHeaders.IfNoneMatch],
            )) {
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
                    call.respondBytes(
                        bytes = result.bytes.toByteArray(),
                        contentType = ContentType.parse(result.mediaType),
                        status = HttpStatusCode.OK,
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            call.application.log.error("Error handling status-list request", e)
            call.respondOAuthError(HttpStatusCode.InternalServerError, "server_error", "Internal server error")
        }
    }
}
