package org.multipaz.tools.server

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.application.log
import io.ktor.server.engine.embeddedServer
import io.ktor.server.http.content.singlePageApplication
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.origin
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.ByteArrayOutputStream

@Serializable
data class ShortenRequest(val path: String)

@Serializable
data class ShortenResponse(val shortCode: String)

@Serializable
data class ErrorResponse(val error: String)

internal const val MAX_SHORTEN_BODY_BYTES = 300 * 1024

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

internal fun Application.configureShortLinkRouting(
    store: ShortLinkStore,
    trustedProxies: Set<String> = parseTrustedProxies(System.getenv("TRUSTED_PROXIES")),
    enableSpaStatic: Boolean = true,
) {
    install(CallLogging)
    routing {
        post("/api/shorten") {
            try {
                val contentLength = call.request.headers[HttpHeaders.ContentLength]?.toLongOrNull()
                if (contentLength != null) {
                    if (contentLength < 0L) {
                        call.respondText(
                            Json.encodeToString(
                                ErrorResponse.serializer(),
                                ErrorResponse("Invalid Content-Length header")
                            ),
                            ContentType.Application.Json,
                            HttpStatusCode.BadRequest
                        )
                        return@post
                    }
                    if (contentLength > MAX_SHORTEN_BODY_BYTES) {
                        call.respondText(
                            Json.encodeToString(
                                ErrorResponse.serializer(),
                                ErrorResponse("Request body too large")
                            ),
                            ContentType.Application.Json,
                            HttpStatusCode.PayloadTooLarge
                        )
                        return@post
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
                        if (bodyOut.size() + read > MAX_SHORTEN_BODY_BYTES) {
                            call.respondText(
                                Json.encodeToString(
                                    ErrorResponse.serializer(),
                                    ErrorResponse("Request body too large")
                                ),
                                ContentType.Application.Json,
                                HttpStatusCode.PayloadTooLarge
                            )
                            return@post
                        }
                        bodyOut.write(buffer, 0, read)
                    }
                }

                val bodyText = bodyOut.toString(Charsets.UTF_8)
                val jsonElement = Json.parseToJsonElement(bodyText)
                val jsonObject = jsonElement as? JsonObject
                    ?: throw IllegalArgumentException("Expected JSON object")
                val pathPrimitive = jsonObject["path"] as? JsonPrimitive
                if (pathPrimitive == null || !pathPrimitive.isString || pathPrimitive.content.isEmpty()) {
                    call.respondText(
                        Json.encodeToString(
                            ErrorResponse.serializer(),
                            ErrorResponse("Missing 'path' parameter")
                        ),
                        ContentType.Application.Json,
                        HttpStatusCode.BadRequest
                    )
                    return@post
                }
                val path = pathPrimitive.content

                val clientIp = resolveClientIp(
                    remoteHost = call.request.origin.remoteHost,
                    xForwardedFor = call.request.headers["X-Forwarded-For"],
                    trustedProxies = trustedProxies
                )

                val code = store.createShortLink(path, clientIp)
                call.respondText(
                    Json.encodeToString(ShortenResponse.serializer(), ShortenResponse(code)),
                    ContentType.Application.Json,
                    HttpStatusCode.OK
                )
            } catch (e: RateLimitExceededException) {
                call.respondText(
                    Json.encodeToString(
                        ErrorResponse.serializer(),
                        ErrorResponse(e.message ?: "Rate limit exceeded")
                    ),
                    ContentType.Application.Json,
                    HttpStatusCode.TooManyRequests
                )
            } catch (e: SerializationException) {
                call.respondText(
                    Json.encodeToString(
                        ErrorResponse.serializer(),
                        ErrorResponse("Invalid JSON request body")
                    ),
                    ContentType.Application.Json,
                    HttpStatusCode.BadRequest
                )
            } catch (e: IllegalArgumentException) {
                call.respondText(
                    Json.encodeToString(
                        ErrorResponse.serializer(),
                        ErrorResponse(e.message ?: "Invalid request")
                    ),
                    ContentType.Application.Json,
                    HttpStatusCode.BadRequest
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                call.application.log.error("Error handling /api/shorten", e)
                call.respondText(
                    Json.encodeToString(
                        ErrorResponse.serializer(),
                        ErrorResponse("Internal server error")
                    ),
                    ContentType.Application.Json,
                    HttpStatusCode.InternalServerError
                )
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

        if (enableSpaStatic) {
            singlePageApplication {
                useResources = true
                filesPath = "static"
                defaultPage = "index.html"
            }
        }
    }
}

object Main {
    @JvmStatic
    fun main(args: Array<String>) {
        val port = System.getenv("PORT")?.toInt() ?: 8012
        println("Starting multipaz-tools server on port $port...")
        val store = runBlocking { ShortLinkStore.createDefault() }

        val server = embeddedServer(Netty, port = port, host = "0.0.0.0") {
            configureShortLinkRouting(store = store)
        }
        server.start(wait = true)
    }
}
