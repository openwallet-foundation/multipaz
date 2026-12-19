@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

/**
 * Public DTO representing one server-configured trusted issuer entry (X.509 IACA or Signed VICAL),
 * compatible with `multipaz-wallet` `default_configuration.json` schema.
 */
@Serializable
data class TrustedIssuerEntryDto(
    @SerialName("display_name") val displayName: String,
    @SerialName("display_icon_url") val displayIconUrl: String? = null,
    @SerialName("privacy_policy_url") val privacyPolicyUrl: String? = null,
    @SerialName("test_only") val testOnly: Boolean = false,
    @SerialName("certificate") val certificate: String? = null,
    @SerialName("vical") val vical: String? = null,
)

/**
 * Response payload returned by `GET /api/verifier/trusted-issuers`.
 */
@Serializable
data class TrustedIssuersResponse(
    @SerialName("trusted_issuers") val trustedIssuers: List<TrustedIssuerEntryDto>,
)

/**
 * Loads, validates, and serves read-only built-in trusted issuer roots (`certificate` or `vical`)
 * from JSON configuration (`VERIFIER_TRUSTED_ISSUERS_FILE`, `data/trusted_issuers.json`, or the
 * bundled `/default_trusted_issuers.json` resource).
 */
class TrustedIssuersService private constructor(
    private val entries: List<TrustedIssuerEntryDto>,
) {
    private val response = TrustedIssuersResponse(trustedIssuers = entries)

    fun getEntries(): List<TrustedIssuerEntryDto> = entries

    fun getResponse(): TrustedIssuersResponse = response

    /**
     * Returns a new [TrustedIssuersService] with [additional] entries prepended (deduplicating by
     * `displayName` so server-injected issuer roots do not duplicate bundled config entries).
     */
    fun withAdditionalEntries(additional: List<TrustedIssuerEntryDto>): TrustedIssuersService {
        if (additional.isEmpty()) return this
        val existingNames = additional.map { it.displayName.lowercase() }.toSet()
        val merged = additional + entries.filterNot { it.displayName.lowercase() in existingNames }
        return TrustedIssuersService(merged)
    }

    companion object {
        internal const val ENV_VAR_NAME = "VERIFIER_TRUSTED_ISSUERS_FILE"
        internal const val DEFAULT_FILE_PATH = "data/trusted_issuers.json"
        internal const val DEFAULT_RESOURCE_PATH = "/default_trusted_issuers.json"
        internal const val MAX_JSON_CHARS = 16 * 1024 * 1024
        internal const val MAX_ENTRIES = 500

        private fun validateHttpsUrl(fieldName: String, raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F } || '\\' in trimmed) {
                throw IllegalArgumentException("$fieldName contains invalid characters")
            }
            val uri = try {
                URI(trimmed)
            } catch (e: Exception) {
                throw IllegalArgumentException("Invalid $fieldName URL: ${e.message}", e)
            }
            if (uri.scheme?.lowercase() != "https" ||
                uri.host.isNullOrBlank() ||
                uri.host.startsWith(".") ||
                uri.userInfo != null
            ) {
                throw IllegalArgumentException("$fieldName must be an https:// URL with a valid host")
            }
            return trimmed
        }

        private fun JsonObject.optionalString(key: String): String? {
            val el = this[key] ?: return null
            if (el is JsonNull) return null
            val prim = el as? JsonPrimitive
                ?: throw IllegalArgumentException("Field '$key' must be a string")
            if (!prim.isString) {
                throw IllegalArgumentException("Field '$key' must be a string")
            }
            return prim.content
        }

        private fun decodeVicalBytes(raw: String): ByteString {
            val compact = raw.filterNot { it.isWhitespace() }
            if (compact.isEmpty()) {
                throw IllegalArgumentException("Field 'vical' must not be empty")
            }
            val isHex = compact.length % 2 == 0 &&
                compact.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
            return if (isHex) {
                compact.fromHex()
            } else if ('-' in compact || '_' in compact) {
                compact.fromBase64Url()
            } else if ('+' in compact || '/' in compact) {
                compact.fromBase64()
            } else {
                try {
                    compact.fromBase64Url()
                } catch (_: Throwable) {
                    compact.fromBase64()
                }
            }
        }

        private fun extractIssuerArray(rawJson: String): JsonArray {
            require(rawJson.length <= MAX_JSON_CHARS) {
                "Trusted issuers JSON exceeds maximum size of $MAX_JSON_CHARS chars"
            }
            val root = try {
                Json.parseToJsonElement(rawJson)
            } catch (e: Exception) {
                throw IllegalArgumentException("Malformed trusted issuers JSON: ${e.message}", e)
            }
            return when (root) {
                is JsonArray -> root
                is JsonObject -> {
                    when {
                        root.containsKey("trusted_issuers") -> {
                            root["trusted_issuers"] as? JsonArray
                                ?: throw IllegalArgumentException("'trusted_issuers' must be a JSON array")
                        }
                        root.containsKey("public_data") -> {
                            val pubObj = root["public_data"] as? JsonObject
                                ?: throw IllegalArgumentException("'public_data' must be a JSON object")
                            pubObj["trusted_issuers"] as? JsonArray
                                ?: throw IllegalArgumentException("'public_data.trusted_issuers' must be a JSON array")
                        }
                        else -> throw IllegalArgumentException(
                            "JSON object must contain 'trusted_issuers' or 'public_data.trusted_issuers'"
                        )
                    }
                }
                else -> throw IllegalArgumentException("Trusted issuers root JSON must be an object or array")
            }
        }

        /**
         * Parses and validates trusted issuer entries from JSON string supporting `{"trusted_issuers": [...]}`,
         * `{"public_data": {"trusted_issuers": [...]}}`, or a bare JSON array `[...]`.
         */
        suspend fun parseTrustedIssuersJson(rawJson: String): List<TrustedIssuerEntryDto> {
            val array = extractIssuerArray(rawJson)
            require(array.size <= MAX_ENTRIES) {
                "Trusted issuers array exceeds maximum of $MAX_ENTRIES entries"
            }
            return array.mapIndexed { idx, element ->
                val obj = element as? JsonObject
                    ?: throw IllegalArgumentException("Trusted issuer entry #$idx must be a JSON object")
                val displayName = obj.optionalString("display_name")?.trim()
                if (displayName.isNullOrEmpty()) {
                    throw IllegalArgumentException("Trusted issuer entry #$idx missing non-blank 'display_name'")
                }
                val displayIconUrl = obj.optionalString("display_icon_url")
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() }
                    ?.let { validateHttpsUrl("display_icon_url", it) }
                val privacyPolicyUrl = obj.optionalString("privacy_policy_url")
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() }
                    ?.let { validateHttpsUrl("privacy_policy_url", it) }

                val testOnlyEl = obj["test_only"]
                val testOnly = when {
                    testOnlyEl == null || testOnlyEl is JsonNull -> false
                    testOnlyEl is JsonPrimitive && !testOnlyEl.isString && testOnlyEl.booleanOrNull != null ->
                        testOnlyEl.booleanOrNull!!
                    else -> throw IllegalArgumentException("Trusted issuer entry #$idx has non-boolean 'test_only'")
                }

                val rawCert = obj.optionalString("certificate")
                if (rawCert != null && rawCert.isBlank()) {
                    throw IllegalArgumentException("Trusted issuer entry #$idx has blank 'certificate'")
                }
                val rawVical = obj.optionalString("vical")
                if (rawVical != null && rawVical.isBlank()) {
                    throw IllegalArgumentException("Trusted issuer entry #$idx has blank 'vical'")
                }
                if ((rawCert != null) == (rawVical != null)) {
                    throw IllegalArgumentException(
                        "Trusted issuer entry #$idx ('$displayName') must specify exactly one of " +
                            "'certificate' or 'vical'"
                    )
                }

                if (rawCert != null) {
                    val cert = parseAndValidateSinglePemCaCert(rawCert, idx, displayName)
                    TrustedIssuerEntryDto(
                        displayName = displayName,
                        displayIconUrl = displayIconUrl,
                        privacyPolicyUrl = privacyPolicyUrl,
                        testOnly = testOnly,
                        certificate = cert.toPem().trim(),
                    )
                } else {
                    val vicalBytes = try {
                        decodeVicalBytes(rawVical!!)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        throw IllegalArgumentException(
                            "Trusted issuer entry #$idx ('$displayName') has malformed VICAL encoding: ${e.message}",
                            e,
                        )
                    }
                    try {
                        SignedVical.parse(encodedSignedVical = vicalBytes)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        throw IllegalArgumentException(
                            "Trusted issuer entry #$idx ('$displayName') failed VICAL signature/structure " +
                                "validation: ${e.message}",
                            e,
                        )
                    }
                    TrustedIssuerEntryDto(
                        displayName = displayName,
                        displayIconUrl = displayIconUrl,
                        privacyPolicyUrl = privacyPolicyUrl,
                        testOnly = testOnly,
                        vical = vicalBytes.toBase64Url(),
                    )
                }
            }
        }

        /**
         * Creates a [TrustedIssuersService] from an explicit raw JSON payload.
         */
        suspend fun fromJson(rawJson: String): TrustedIssuersService =
            TrustedIssuersService(parseTrustedIssuersJson(rawJson))

        private suspend fun parseAndValidateSinglePemCaCert(
            rawPem: String,
            idx: Int,
            displayName: String,
        ): X509Cert {
            val trimmedCert = rawPem.trim()
            if (trimmedCert.contains("PRIVATE KEY", ignoreCase = true)) {
                throw IllegalArgumentException(
                    "Trusted issuer entry #$idx ('$displayName') must not contain private key material"
                )
            }
            val lines = trimmedCert.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
            if (lines.size < 3 ||
                lines.first() != "-----BEGIN CERTIFICATE-----" ||
                lines.last() != "-----END CERTIFICATE-----" ||
                lines.subList(1, lines.size - 1).any {
                    it.startsWith("-----") || it.contains("-----BEGIN ") || it.contains("-----END ")
                }
            ) {
                throw IllegalArgumentException(
                    "Trusted issuer entry #$idx ('$displayName') must contain exactly one PEM CERTIFICATE block"
                )
            }
            return try {
                val cert = X509Cert.fromPem(trimmedCert)
                X509CertChain(listOf(cert)).validate(validateValidity = false, validateCaValidity = false)
                val pubKey = cert.publicKey
                val notBefore = cert.validityNotBefore
                val notAfter = cert.validityNotAfter
                require(notAfter >= notBefore) {
                    "validityNotAfter ($notAfter) precedes validityNotBefore ($notBefore)"
                }
                if (cert.subjectKeyIdentifier == null) {
                    throw IllegalArgumentException(
                        "Trusted issuer entry #$idx ('$displayName') certificate is missing " +
                            "SubjectKeyIdentifier extension"
                    )
                }
                if (cert.basicConstraints?.first != true) {
                    throw IllegalArgumentException(
                        "Trusted issuer entry #$idx ('$displayName') certificate is not a CA " +
                            "(BasicConstraints cA != true)"
                    )
                }
                if (X509KeyUsage.KEY_CERT_SIGN !in cert.keyUsage) {
                    throw IllegalArgumentException(
                        "Trusted issuer entry #$idx ('$displayName') certificate lacks KEY_CERT_SIGN key usage"
                    )
                }
                if (cert.subject == cert.issuer) {
                    cert.verify(pubKey)
                }
                cert
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Throwable) {
                throw IllegalArgumentException(
                    "Trusted issuer entry #$idx ('$displayName') has invalid PEM certificate: ${e.message}",
                    e,
                )
            }
        }

        private fun readBoundedFile(path: Path): String {
            val size = Files.size(path)
            require(size <= MAX_JSON_CHARS.toLong()) {
                "Trusted issuers file $path exceeds maximum size of $MAX_JSON_CHARS bytes"
            }
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            Files.newInputStream(path).use { input ->
                while (true) {
                    val read = input.read(buf)
                    if (read == -1) break
                    if (out.size() + read > MAX_JSON_CHARS) {
                        throw IllegalArgumentException(
                            "Trusted issuers file $path exceeds maximum size of $MAX_JSON_CHARS bytes"
                        )
                    }
                    out.write(buf, 0, read)
                }
            }
            return String(out.toByteArray(), StandardCharsets.UTF_8)
        }

        /**
         * Loads trusted issuers in precedence order:
         * 1. [ENV_VAR_NAME] (`VERIFIER_TRUSTED_ISSUERS_FILE`) path if set (fails fast if missing/invalid).
         * 2. [defaultFilePath] (`data/trusted_issuers.json`) if present on disk (fails fast if invalid).
         * 3. Bundled classpath resource [DEFAULT_RESOURCE_PATH] (`/default_trusted_issuers.json`).
         */
        suspend fun createDefault(
            envProvider: (String) -> String? = System::getenv,
            defaultFilePath: String = DEFAULT_FILE_PATH,
        ): TrustedIssuersService {
            val envPath = envProvider(ENV_VAR_NAME)?.trim()?.takeIf { it.isNotEmpty() }
            val rawJson = when {
                envPath != null -> {
                    val path = Paths.get(envPath)
                    if (!Files.isRegularFile(path)) {
                        throw IllegalStateException(
                            "$ENV_VAR_NAME file does not exist or is not a regular file: $envPath"
                        )
                    }
                    readBoundedFile(path)
                }
                Files.isRegularFile(Paths.get(defaultFilePath)) -> {
                    readBoundedFile(Paths.get(defaultFilePath))
                }
                else -> {
                    val stream = TrustedIssuersService::class.java.getResourceAsStream(DEFAULT_RESOURCE_PATH)
                        ?: throw IllegalStateException("Missing bundled resource $DEFAULT_RESOURCE_PATH")
                    stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                }
            }
            return fromJson(rawJson)
        }
    }
}
