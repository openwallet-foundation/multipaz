package org.multipaz.issuer.openid4vci

import kotlinx.io.bytestring.ByteString
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Structured OAuth 2.0 / OpenID4VCI protocol error carrying an HTTP status code, RFC error code,
 * human-readable description, and optional response headers.
 *
 * @property statusCode HTTP status code to return to the client.
 * @property error RFC 6749 / OpenID4VCI `error` code.
 * @property errorDescription Human-readable `error_description` value.
 * @property headers Optional HTTP response headers to include with the error response.
 */
class OpenId4VciException(
    val statusCode: Int,
    val error: String,
    val errorDescription: String,
    val headers: Map<String, String> = emptyMap(),
) : RuntimeException(errorDescription)

/**
 * Framework-agnostic HTTP request representation consumed by [OpenId4VciServer].
 *
 * @property method HTTP request method (for example `"POST"`).
 * @property headers Request headers mapped from header name to list of values (matched case-insensitively).
 * @property body Raw UTF-8 request body string (used by JSON endpoints such as `/credential`).
 * @property formParameters Decoded `application/x-www-form-urlencoded` parameters (used by `/par` and `/token`).
 * @property clientIp Resolved client IP address passed through to [OpenId4VciCredentialMinter].
 */
data class IssuerHttpRequest(
    val method: String,
    val headers: Map<String, List<String>> = emptyMap(),
    val body: String = "",
    val formParameters: Map<String, String> = emptyMap(),
    val clientIp: String = "unknown",
) {
    /**
     * Returns the first value for header [name] using ASCII case-insensitive matching, or `null` if absent.
     *
     * @param name Header name to look up.
     * @return First matching header value, or `null`.
     */
    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.firstOrNull()

    /**
     * Returns all values for header [name] using ASCII case-insensitive matching.
     *
     * @param name Header name to look up.
     * @return List of matching header values, or an empty list if absent.
     */
    fun allHeaders(name: String): List<String> =
        headers.entries
            .filter { it.key.equals(name, ignoreCase = true) }
            .flatMap { it.value }
}

/**
 * Framework-agnostic HTTP response representation returned by [OpenId4VciServer].
 *
 * @property statusCode HTTP status code.
 * @property contentType MIME `Content-Type` header value.
 * @property body Response payload bytes.
 * @property headers Additional HTTP response headers.
 */
data class IssuerHttpResponse(
    val statusCode: Int,
    val contentType: String = "application/json",
    val body: ByteString,
    val headers: Map<String, String> = emptyMap(),
) {
    companion object {
        /**
         * Creates an `application/json` [IssuerHttpResponse] encoded as UTF-8.
         *
         * @param statusCode HTTP status code.
         * @param body Serialized JSON string.
         * @param headers Optional additional HTTP response headers.
         * @return Constructed [IssuerHttpResponse].
         */
        fun json(
            statusCode: Int,
            body: String,
            headers: Map<String, String> = emptyMap(),
        ): IssuerHttpResponse = IssuerHttpResponse(
            statusCode = statusCode,
            contentType = "application/json",
            body = ByteString(body.encodeToByteArray()),
            headers = headers,
        )
    }
}

internal fun encodeUrlComponent(value: String): String =
    URLEncoder.encode(value, StandardCharsets.UTF_8)
        .replace("+", "%20")
        .replace("%7E", "~")

internal fun parseFormUrlEncoded(raw: String): Map<String, String> {
    if (raw.isEmpty()) return emptyMap()
    val result = linkedMapOf<String, String>()
    for (pair in raw.split('&')) {
        if (pair.isEmpty()) continue
        val idx = pair.indexOf('=')
        val key = if (idx >= 0) {
            URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8)
        } else {
            URLDecoder.decode(pair, StandardCharsets.UTF_8)
        }
        val value = if (idx >= 0) {
            URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8)
        } else {
            ""
        }
        if (key in result) {
            throw OpenId4VciException(400, "invalid_request", "Duplicate form parameter '$key'")
        }
        result[key] = value
    }
    return result
}

internal fun validateHttpBaseUrl(rawUrl: String, name: String): String {
    val trimmed = rawUrl.trim().trimEnd('/')
    require(trimmed.isNotEmpty()) { "$name must not be blank" }
    val uri = try {
        URI(trimmed)
    } catch (e: Exception) {
        throw IllegalArgumentException("Invalid $name '$rawUrl': ${e.message}", e)
    }
    val scheme = uri.scheme?.lowercase()
    require(scheme == "http" || scheme == "https") {
        "$name must use http or https scheme: '$rawUrl'"
    }
    require(!uri.host.isNullOrBlank()) {
        "$name must include a valid host: '$rawUrl'"
    }
    require(uri.rawUserInfo == null) {
        "$name must not contain userinfo: '$rawUrl'"
    }
    require(uri.rawQuery == null && uri.rawFragment == null) {
        "$name must not contain query parameters or fragments: '$rawUrl'"
    }
    return trimmed
}
