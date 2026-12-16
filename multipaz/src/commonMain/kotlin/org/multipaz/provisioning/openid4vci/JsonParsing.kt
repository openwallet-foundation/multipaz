// ByteReadChannel.readAvailable lives in io.ktor.utils.io; needed for bounded streaming reads.
@file:Suppress("ForbiddenImport")

package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLProtocol
import io.ktor.http.parseUrl
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import org.multipaz.crypto.Algorithm
import org.multipaz.openid.claim.OpenID4VCIClaimDescription
import org.multipaz.openid.claim.OpenID4VCIClaimDisplay
import org.multipaz.provisioning.Display
import org.multipaz.util.Logger
import org.multipaz.util.fromBase64
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

private const val TAG = "JsonParsing"
internal const val MAX_OPENID4VCI_IMAGE_BYTES = 2 * 1024 * 1024
internal const val MAX_OPENID4VCI_OFFER_BYTES = 256 * 1024
private const val MAX_OPENID4VCI_REDIRECTS = 5
private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
private val SCHEME_PREFIX_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*:")
internal val OPENID4VCI_FETCH_TIMEOUT: Duration = 10.seconds

/**
 * Parses OpenID4VCI JSON objects.
 *
 * @param source describes what is parsed, used in error messages.
 * @param imageFetchTimeout the timeout for fetching each display image.
 */
internal open class JsonParsing(
    val source: String,
    private val imageFetchTimeout: Duration = OPENID4VCI_FETCH_TIMEOUT
) {
    fun preferredAlgorithm(
        available: JsonArray?,
        clientPreferences: OpenID4VCIClientPreferences
    ): Algorithm {
        if (available == null) {
            return Algorithm.ESP256
        }
        // Accept both JOSE and COSE identifiers
        val availableJoseSet = available
            .filterIsInstance<JsonPrimitive>()
            .filter { it.isString }
            .map { it.content }
            .toSet()
        val availableCoseSet = available
            .filterIsInstance<JsonPrimitive>()
            .filter { !it.isString }
            .mapNotNull { it.intOrNull }
            .toSet()
        return clientPreferences.signingAlgorithms.firstOrNull {
            val cose = it.coseAlgorithmIdentifier
            val jose = it.joseAlgorithmIdentifier
            (cose != null && availableCoseSet.contains(cose)) ||
                    (jose != null && availableJoseSet.contains(jose))
        } ?: throw IllegalStateException("$source: No supported signing algorithm")
    }

    fun JsonObject.string(name: String): String {
        val value = this[name]
        if (value !is JsonPrimitive || !value.isString) {
            throw IllegalStateException("$source: $name must be a string")
        }
        return value.content
    }

    fun JsonObject.stringOrNull(name: String): String? {
        val value = this[name] ?: return null
        if (value is JsonNull) {
            return null
        }
        if (value !is JsonPrimitive || !value.isString) {
            throw IllegalStateException("$source: $name must be a string")
        }
        return value.content
    }

    fun JsonObject.booleanOrNull(name: String): Boolean? {
        val value = this[name] ?: return null
        if (value is JsonNull) {
            return null
        }
        val primitive = value as? JsonPrimitive
        if (primitive == null || primitive.isString) {
            throw IllegalStateException("$source: $name must be a boolean")
        }
        return primitive.booleanOrNull
            ?: throw IllegalStateException("$source: $name must be a boolean")
    }

    fun JsonObject.integer(name: String): Int {
        val value = this[name]
        if (value is JsonPrimitive && !value.isString) {
            val intValue = value.intOrNull
            if (intValue != null) {
                return intValue
            }
        }
        throw IllegalStateException("$source: $name must be an integer")
    }

    fun JsonObject.integerOrNull(name: String): Int? {
        val value = this[name]
        if (value is JsonPrimitive && !value.isString) {
            val intValue = value.intOrNull
            if (intValue != null) {
                return intValue
            }
        }
        return null
    }

    fun JsonObject.obj(name: String): JsonObject {
        val value = this[name]
        if (value !is JsonObject) {
            throw IllegalStateException("$source: $name must be an object")
        }
        return value
    }

    fun JsonObject.objOrNull(name: String): JsonObject? {
        val value = this[name] ?: return null
        if (value !is JsonObject) {
            throw IllegalStateException("$source: $name must be an object")
        }
        return value
    }

    fun JsonObject.array(name: String): JsonArray {
        val value = this[name]
        if (value !is JsonArray) {
            throw IllegalStateException("$source: $name must be an array")
        }
        return value
    }

    fun JsonObject.arrayOrNull(name: String): JsonArray? {
        val value = this[name] ?: return null
        if (value !is JsonArray) {
            throw IllegalStateException("$source: $name must be an array")
        }
        return value
    }

    /**
     * Extracts the claims descriptions from the `claims` array of [element], as defined in Appendix B.2 of
     * OpenID4VCI 1.0.
     *
     * The path, the display properties and `mandatory` are kept. Claims descriptions with a malformed path and
     * display objects which are malformed are skipped, and a `mandatory` value which is not a boolean is taken as
     * `false`, since they only affect how the credential is presented to the user.
     *
     * @param element the `credential_metadata` object of a credential configuration, or `null`.
     * @return the claims descriptions, or `null` if [element] has no `claims` array.
     */
    fun extractClaims(element: JsonObject?): List<OpenID4VCIClaimDescription>? {
        val claims = element?.get("claims") as? JsonArray ?: return null
        return claims.mapNotNull { claim ->
            val description = (claim as? JsonObject)?.let { parseClaimDescription(it) }
            if (description == null) {
                Logger.w(TAG, "$source: ignoring malformed claims description: $claim")
            }
            description
        }
    }

    private fun parseClaimDescription(claim: JsonObject): OpenID4VCIClaimDescription? {
        val path = claim["path"] as? JsonArray ?: return null
        val isValidPath = path.isNotEmpty() && path.all { element ->
            element is JsonNull || (element is JsonPrimitive &&
                    (element.isString || (element.longOrNull?.let { it >= 0 } ?: false)))
        }
        if (!isValidPath) {
            return null
        }
        val display = (claim["display"] ?: JsonArray(emptyList())) as? JsonArray ?: return null
        return OpenID4VCIClaimDescription(
            path = path,
            display = display.mapNotNull { item ->
                val obj = item as? JsonObject
                // Both are optional, but must be strings when present.
                val name = obj?.get("name")
                val locale = obj?.get("locale")
                if (obj == null || !isOptionalString(name) || !isOptionalString(locale)) {
                    Logger.w(TAG, "$source: ignoring malformed claim display: $item")
                    return@mapNotNull null
                }
                OpenID4VCIClaimDisplay(
                    name = (name as? JsonPrimitive)?.contentOrNull,
                    locale = (locale as? JsonPrimitive)?.contentOrNull
                )
            },
            mandatory = parseMandatory(claim["mandatory"])
        )
    }

    // OpenID4VCI 1.0 Appendix B.2: `mandatory` is an optional boolean which defaults to `false`.
    private fun parseMandatory(value: JsonElement?): Boolean {
        if (value == null) {
            return false
        }
        val mandatory = (value as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
        if (mandatory == null) {
            Logger.w(TAG, "$source: ignoring malformed claim mandatory: $value")
            return false
        }
        return mandatory
    }

    private fun isOptionalString(value: JsonElement?): Boolean =
        value == null || value is JsonNull || (value is JsonPrimitive && value.isString)

    suspend fun extractDisplay(
        element: JsonObject?,
        httpClient: HttpClient,
        clientPreferences: OpenID4VCIClientPreferences,
        fetchImages: Boolean = true,
    ): Display {
        val displayJson = element?.arrayOrNull("display")
        if (displayJson == null || displayJson.isEmpty()) {
            return Display("Untitled")
        }
        var bestMatch: JsonObject? = null
        var bestRank = Int.MAX_VALUE
        for (displayObj in displayJson) {
            if (displayObj !is JsonObject) {
                throw IllegalStateException("Invalid display object in metadata")
            }
            val locale = displayObj["locale"]
            val localeText = if (locale == null) {
                "unknown"
            } else {
                if (locale !is JsonPrimitive || !locale.isString) {
                    throw IllegalStateException("Invalid display object in metadata")
                }
                locale.content
            }
            // TODO: we only do exact locale matches now, that's too restrictive
            val index = clientPreferences.locales.indexOf(localeText)
            val rank = if (index >= 0) index else clientPreferences.locales.size
            if (bestRank > rank) {
                bestRank = rank
                bestMatch = displayObj
            }
        }
        return Display(
            text = bestMatch!!.string("name"),
            logo = if (fetchImages) {
                loadImage(
                    logoObj = bestMatch.objOrNull("logo"),
                    httpClient = httpClient
                )
            } else {
                null
            },
            description = bestMatch.stringOrNull("description"),
            backgroundColor = bestMatch.stringOrNull("background_color"),
            textColor = bestMatch.stringOrNull("text_color"),
            backgroundImage = if (fetchImages) {
                loadImage(
                    logoObj = bestMatch.objOrNull("background_image"),
                    httpClient = httpClient
                )
            } else {
                null
            }
        )
    }

    private suspend fun loadImage(
        logoObj: JsonObject?,
        httpClient: HttpClient
    ): ByteString? {
        val uri = logoObj?.stringOrNull("uri") ?: return null
        if (uri.startsWith("data:")) {
            val start = uri.indexOf(",")
            if (start <= 0) {
                throw IllegalStateException("$source: invalid data URI for display image")
            }
            val base64Part = uri.substring(start + 1)
            val maxEncodedLen = (MAX_OPENID4VCI_IMAGE_BYTES.toLong() * 4L) / 3L + 16L
            if (base64Part.length > maxEncodedLen) {
                throw IllegalStateException(
                    "$source: inline image data URI exceeds maximum size ($MAX_OPENID4VCI_IMAGE_BYTES bytes)"
                )
            }
            val decoded = base64Part.fromBase64()
            if (decoded.size > MAX_OPENID4VCI_IMAGE_BYTES) {
                throw IllegalStateException(
                    "$source: inline image exceeds maximum size ($MAX_OPENID4VCI_IMAGE_BYTES bytes)"
                )
            }
            return ByteString(decoded)
        }
        validateExternalHttpsUrl(uri, "$source display image URI")
        // Display images are only cosmetic, so an image which cannot be fetched (e.g. its host does not resolve,
        // the connection fails or times out, or it is too large) is left out instead of failing the metadata.
        val bytes = try {
            readBoundedBytes(
                httpClient = httpClient,
                uri = uri,
                maxBytes = MAX_OPENID4VCI_IMAGE_BYTES,
                label = "Display image",
                throwOnNonOk = false,
                validateRedirectTarget = true,
                timeout = imageFetchTimeout,
            )
        } catch (e: TimeoutCancellationException) {
            // Only the timeout of readBoundedBytes() is absorbed. A TimeoutCancellationException from a timeout of
            // the caller, e.g. an enclosing withTimeout(), means this coroutine is cancelled and must propagate.
            currentCoroutineContext().ensureActive()
            Logger.w(TAG, "$source: timed out fetching display image $uri", e)
            null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.w(TAG, "$source: ignoring display image $uri which could not be fetched", e)
            null
        } ?: return null
        return ByteString(bytes)
    }

    internal fun validateHttpsUrl(uri: String, label: String) {
        if (!uri.startsWith("https://", ignoreCase = true)) {
            throw IllegalStateException("$label must use https: '$uri'")
        }
        val rawAuthority = uri.substringAfter("://")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
        if (rawAuthority.contains('@') || rawAuthority.contains('\\')) {
            throw IllegalStateException("$label must not contain userinfo or backslashes")
        }
        val parsed = parseUrl(uri)
            ?: throw IllegalStateException("$label is not a valid URL: '$uri'")
        if (parsed.protocol != URLProtocol.HTTPS) {
            throw IllegalStateException("$label must use https")
        }
        if (parsed.user != null || parsed.password != null) {
            throw IllegalStateException("$label must not contain userinfo")
        }
        if (parsed.host.isEmpty()) {
            throw IllegalStateException("$label must contain a non-empty host")
        }
    }

    internal fun validateExternalHttpsUrl(uri: String, label: String) {
        validateHttpsUrl(uri, label)
        val parsed = parseUrl(uri)!!
        val host = parsed.host.trim().trimStart('[').trimEnd(']').lowercase().substringBefore('%')
        if (isDisallowedExternalHost(host)) {
            throw IllegalStateException("$label targets a disallowed host '$host'")
        }
    }

    internal suspend fun readBoundedBytes(
        httpClient: HttpClient,
        uri: String,
        maxBytes: Int,
        label: String,
        throwOnNonOk: Boolean = true,
        validateRedirectTarget: Boolean = false,
        timeout: Duration = OPENID4VCI_FETCH_TIMEOUT,
    ): ByteArray? = withContext(Dispatchers.Default) {
        withTimeout(timeout) {
            val fetchClient = if (validateRedirectTarget) {
                httpClient.config { followRedirects = false }
            } else {
                httpClient
            }
            try {
                var currentUri = uri
                var redirects = 0
                var done = false
                var result: ByteArray? = null
                while (!done) {
                    var nextRedirectUri: String? = null
                    result = fetchClient.prepareGet(currentUri).execute { response ->
                        if (validateRedirectTarget && response.status.value in REDIRECT_STATUS_CODES) {
                            if (redirects >= MAX_OPENID4VCI_REDIRECTS) {
                                throw IllegalStateException(
                                    "$label exceeded maximum redirects ($MAX_OPENID4VCI_REDIRECTS)"
                                )
                            }
                            val location = response.headers[HttpHeaders.Location]?.trim()
                            if (location.isNullOrEmpty()) {
                                throw IllegalStateException("$label redirect response missing Location header")
                            }
                            val resolved = resolveRedirectUri(currentUri, location)
                            validateExternalHttpsUrl(resolved, "$label redirect URL")
                            nextRedirectUri = resolved
                            return@execute null
                        }
                        if (validateRedirectTarget) {
                            validateExternalHttpsUrl(
                                response.call.request.url.toString(),
                                "$label final URL"
                            )
                        }
                        if (response.status != HttpStatusCode.OK) {
                            if (throwOnNonOk) {
                                throw IllegalStateException(
                                    "Error retrieving $label from '$uri': ${response.status}"
                                )
                            }
                            return@execute null
                        }
                        readResponseBodyBounded(
                            response = response,
                            maxBytes = maxBytes,
                            label = label
                        )
                    }
                    val redirectTarget = nextRedirectUri
                    if (redirectTarget != null) {
                        currentUri = redirectTarget
                        redirects++
                    } else {
                        done = true
                    }
                }
                result
            } finally {
                if (fetchClient !== httpClient) {
                    fetchClient.close()
                }
            }
        }
    }

    private suspend fun readResponseBodyBounded(
        response: HttpResponse,
        maxBytes: Int,
        label: String,
    ): ByteArray {
        val contentLength = response.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        if (contentLength != null && contentLength > maxBytes) {
            throw IllegalStateException("$label response exceeds maximum size ($maxBytes bytes)")
        }
        val channel = response.bodyAsChannel()
        val out = ByteStringBuilder()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val read = try {
                channel.readAvailable(buf, 0, buf.size)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IllegalStateException("Failed reading $label response body", e)
            }
            if (read < 0) {
                break
            }
            if (read == 0) {
                continue
            }
            total += read
            if (total > maxBytes) {
                throw IllegalStateException("$label response exceeds maximum size ($maxBytes bytes)")
            }
            out.append(buf, 0, read)
        }
        return out.toByteString().toByteArray()
    }

    private fun resolveRedirectUri(currentUri: String, location: String): String {
        if (SCHEME_PREFIX_REGEX.find(location) != null) {
            return location
        }
        val base = parseUrl(currentUri)
            ?: throw IllegalStateException("Invalid base URL '$currentUri'")
        if (location.startsWith("//")) {
            return "${base.protocol.name}:$location"
        }
        val baseOrigin = if (base.port == base.protocol.defaultPort) {
            "${base.protocol.name}://${base.host}"
        } else {
            "${base.protocol.name}://${base.host}:${base.port}"
        }
        if (location.startsWith("/")) {
            return "$baseOrigin$location"
        }
        if (location.startsWith("?") || location.startsWith("#")) {
            return "$baseOrigin${base.encodedPath}$location"
        }
        val baseDir = base.encodedPath.substringBeforeLast('/', "")
        return "$baseOrigin$baseDir/$location"
    }

    private fun isDisallowedExternalHost(host: String): Boolean {
        if (host.isEmpty() ||
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local")
        ) {
            return true
        }
        // IPv6 addresses
        if (':' in host) {
            if (host == "::1" ||
                host == "::" ||
                host == "0:0:0:0:0:0:0:1" ||
                host == "0:0:0:0:0:0:0:0" ||
                host.startsWith("fe80:") ||
                host.startsWith("fc") ||
                host.startsWith("fd")
            ) {
                return true
            }
            if (host.startsWith("::ffff:")) {
                val mappedV4 = host.removePrefix("::ffff:")
                return isDisallowedExternalHost(mappedV4)
            }
            return false
        }
        // Reject integer/hex single-label IP encodings such as 2130706433 or 0x7f000001
        if ('.' !in host) {
            if (host.startsWith("0x") || host.all { it.isDigit() }) {
                return true
            }
            return false
        }
        val parts = host.split('.')
        if (parts.all { part -> part.isNotEmpty() && (part.all { it.isDigit() } || part.startsWith("0x")) }) {
            if (parts.size != 4) {
                return true
            }
            val octets = parts.map { part ->
                val value = if (part.startsWith("0x")) null else part.toIntOrNull()
                if (value == null || value !in 0..255) {
                    return true
                }
                value
            }
            val a = octets[0]
            val b = octets[1]
            return a == 0 ||
                a == 10 ||
                a == 127 ||
                (a == 100 && b in 64..127) ||
                (a == 169 && b == 254) ||
                (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) ||
                a >= 224
        }
        return false
    }

}