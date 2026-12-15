package org.multipaz.tools.server

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.Locale

/**
 * Validated Android Digital Asset Links target configuration.
 */
data class AndroidAppLinkConfig(
    val packageName: String,
    val sha256CertFingerprints: List<String>,
)

/**
 * Validated Apple App Site Association configuration.
 */
data class IosAppLinkConfig(
    val appIds: List<String>,
    val paths: List<String>,
)

/**
 * Loads, validates, and renders Android `/.well-known/assetlinks.json` and iOS
 * `/.well-known/apple-app-site-association` payloads from `APPLINKS_CONFIG_FILE`,
 * `data/applinks.json`, or the bundled `/default_applinks.json` resource.
 */
class AppLinksService private constructor(
    val androidEntries: List<AndroidAppLinkConfig>,
    val iosConfig: IosAppLinkConfig,
) {
    val assetLinksJson: String = prettyJson.encodeToString(
        JsonElement.serializer(),
        buildAssetLinksElement(androidEntries),
    )

    val appleAppSiteAssociationJson: String = prettyJson.encodeToString(
        JsonElement.serializer(),
        buildAppleAppSiteAssociationElement(iosConfig),
    )

    companion object {
        internal const val ENV_VAR_NAME = "APPLINKS_CONFIG_FILE"
        internal const val DEFAULT_FILE_PATH = "data/applinks.json"
        internal const val DEFAULT_RESOURCE_PATH = "/default_applinks.json"
        internal const val MAX_JSON_CHARS = 1 * 1024 * 1024
        internal const val MAX_ENTRIES = 200

        private val prettyJson = Json { prettyPrint = true }

        private val PACKAGE_NAME_REGEX =
            Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
        private val SHA256_FINGERPRINT_REGEX =
            Regex("^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$")
        private val IOS_APP_ID_REGEX =
            Regex("^[A-Z0-9]{10}\\.[A-Za-z0-9.-]+$")

        private fun JsonObject.requireObject(key: String): JsonObject {
            val el = this[key] ?: throw IllegalArgumentException("Missing required '$key' object")
            return el as? JsonObject ?: throw IllegalArgumentException("Field '$key' must be a JSON object")
        }

        private fun JsonObject.requireArray(key: String, context: String): JsonArray {
            val el = this[key] ?: throw IllegalArgumentException("Missing required '$key' array in $context")
            return el as? JsonArray ?: throw IllegalArgumentException("Field '$key' in $context must be a JSON array")
        }

        private fun JsonObject.requireString(key: String, context: String): String {
            val el = this[key] ?: throw IllegalArgumentException("Missing required '$key' string in $context")
            val prim = el as? JsonPrimitive
                ?: throw IllegalArgumentException("Field '$key' in $context must be a string")
            if (!prim.isString) {
                throw IllegalArgumentException("Field '$key' in $context must be a string")
            }
            return prim.content
        }

        private fun JsonArray.requireStrings(fieldName: String, context: String): List<String> {
            require(size <= MAX_ENTRIES) {
                "Field '$fieldName' in $context exceeds maximum of $MAX_ENTRIES entries"
            }
            return mapIndexed { idx, element ->
                val prim = element as? JsonPrimitive
                    ?: throw IllegalArgumentException("'$fieldName[$idx]' in $context must be a string")
                if (!prim.isString) {
                    throw IllegalArgumentException("'$fieldName[$idx]' in $context must be a string")
                }
                prim.content
            }
        }

        private fun validatePackageName(raw: String, idx: Int): String {
            val trimmed = raw.trim()
            if (!PACKAGE_NAME_REGEX.matches(trimmed)) {
                throw IllegalArgumentException(
                    "Android app-link entry #$idx has invalid 'package_name': '$raw'"
                )
            }
            return trimmed
        }

        private fun validateSha256Fingerprint(raw: String, entryIdx: Int, fpIdx: Int): String {
            val trimmed = raw.trim()
            if (!SHA256_FINGERPRINT_REGEX.matches(trimmed)) {
                throw IllegalArgumentException(
                    "Android app-link entry #$entryIdx fingerprint #$fpIdx must be 32 colon-separated hex bytes"
                )
            }
            return trimmed.uppercase(Locale.ROOT)
        }

        private fun validateIosAppId(raw: String, idx: Int): String {
            val trimmed = raw.trim()
            if (!IOS_APP_ID_REGEX.matches(trimmed) ||
                trimmed.endsWith(".") ||
                trimmed.contains("..")
            ) {
                throw IllegalArgumentException(
                    "iOS 'app_ids[$idx]' must have form '<TEAMID>.<bundle-id>': '$raw'"
                )
            }
            return trimmed
        }

        private fun validateIosPath(raw: String, idx: Int): String {
            if (raw.isEmpty() ||
                !raw.startsWith("/") ||
                raw.startsWith("//") ||
                raw.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F } ||
                '\\' in raw ||
                '?' in raw ||
                '#' in raw
            ) {
                throw IllegalArgumentException("iOS 'paths[$idx]' is not a valid path pattern: '$raw'")
            }
            val segments = raw.split('/')
            if (segments.any { it == "." || it == ".." }) {
                throw IllegalArgumentException("iOS 'paths[$idx]' must not contain '.' or '..' segments: '$raw'")
            }
            return raw
        }

        private fun buildAssetLinksElement(entries: List<AndroidAppLinkConfig>): JsonElement =
            buildJsonArray {
                // Emit one Digital Asset Links entry per (package_name, fingerprint) pair
                // so single-signer APKs match cleanly against individual target entries.
                val seenPairs = LinkedHashSet<Pair<String, String>>()
                for (entry in entries) {
                    for (fingerprint in entry.sha256CertFingerprints) {
                        if (!seenPairs.add(entry.packageName to fingerprint)) {
                            continue
                        }
                        addJsonObject {
                            putJsonArray("relation") {
                                add("delegate_permission/common.handle_all_urls")
                            }
                            putJsonObject("target") {
                                put("namespace", "android_app")
                                put("package_name", entry.packageName)
                                putJsonArray("sha256_cert_fingerprints") {
                                    add(fingerprint)
                                }
                            }
                        }
                    }
                }
            }

        private fun buildAppleAppSiteAssociationElement(iosConfig: IosAppLinkConfig): JsonElement =
            buildJsonObject {
                val appIdsJson = buildJsonArray {
                    for (appId in iosConfig.appIds) {
                        add(appId)
                    }
                }
                putJsonObject("applinks") {
                    putJsonArray("details") {
                        addJsonObject {
                            put("appIDs", appIdsJson)
                            putJsonArray("components") {
                                for (path in iosConfig.paths) {
                                    addJsonObject {
                                        put("/", path)
                                    }
                                }
                            }
                        }
                    }
                }
                putJsonObject("webcredentials") {
                    put("apps", appIdsJson)
                }
            }

        /**
         * Parses and validates an app-links JSON configuration string.
         */
        fun fromJson(rawJson: String): AppLinksService {
            require(rawJson.length <= MAX_JSON_CHARS) {
                "App-links JSON exceeds maximum size of $MAX_JSON_CHARS chars"
            }
            val root = try {
                Json.parseToJsonElement(rawJson)
            } catch (e: Exception) {
                throw IllegalArgumentException("Malformed app-links JSON: ${e.message}", e)
            }
            val rootObj = root as? JsonObject
                ?: throw IllegalArgumentException("App-links root JSON must be an object")

            val androidArray = rootObj.requireArray("android", "root")
            require(androidArray.size <= MAX_ENTRIES) {
                "Android app-links array exceeds maximum of $MAX_ENTRIES entries"
            }
            val androidEntries = androidArray.mapIndexed { idx, element ->
                val obj = element as? JsonObject
                    ?: throw IllegalArgumentException("Android app-link entry #$idx must be a JSON object")
                val packageName = validatePackageName(obj.requireString("package_name", "android[$idx]"), idx)
                val rawFingerprints = obj.requireArray("sha256_cert_fingerprints", "android[$idx]")
                    .requireStrings("sha256_cert_fingerprints", "android[$idx]")
                if (rawFingerprints.isEmpty()) {
                    throw IllegalArgumentException(
                        "Android app-link entry #$idx ('$packageName') must specify at least one SHA-256 fingerprint"
                    )
                }
                val fingerprints = rawFingerprints
                    .mapIndexed { fpIdx, rawFp -> validateSha256Fingerprint(rawFp, idx, fpIdx) }
                    .distinct()
                AndroidAppLinkConfig(
                    packageName = packageName,
                    sha256CertFingerprints = fingerprints,
                )
            }

            val iosObj = rootObj.requireObject("ios")
            val rawAppIds = iosObj.requireArray("app_ids", "ios").requireStrings("app_ids", "ios")
            val appIds = rawAppIds
                .mapIndexed { idx, rawAppId -> validateIosAppId(rawAppId, idx) }
                .distinct()
            val rawPaths = iosObj.requireArray("paths", "ios").requireStrings("paths", "ios")
            if (appIds.isNotEmpty() && rawPaths.isEmpty()) {
                throw IllegalArgumentException("iOS app-links configuration must specify at least one path")
            }
            val paths = rawPaths
                .mapIndexed { idx, rawPath -> validateIosPath(rawPath, idx) }
                .distinct()

            return AppLinksService(
                androidEntries = androidEntries,
                iosConfig = IosAppLinkConfig(
                    appIds = appIds,
                    paths = paths,
                ),
            )
        }

        private fun readBoundedFile(path: Path): String {
            val size = Files.size(path)
            require(size <= MAX_JSON_CHARS.toLong()) {
                "App-links config file $path exceeds maximum size of $MAX_JSON_CHARS bytes"
            }
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            Files.newInputStream(path).use { input ->
                while (true) {
                    val read = input.read(buf)
                    if (read == -1) break
                    if (out.size() + read > MAX_JSON_CHARS) {
                        throw IllegalArgumentException(
                            "App-links config file $path exceeds maximum size of $MAX_JSON_CHARS bytes"
                        )
                    }
                    out.write(buf, 0, read)
                }
            }
            return String(out.toByteArray(), StandardCharsets.UTF_8)
        }

        /**
         * Loads app-links configuration in precedence order:
         * 1. [ENV_VAR_NAME] (`APPLINKS_CONFIG_FILE`) path if set (fails fast if missing/invalid).
         * 2. [defaultFilePath] (`data/applinks.json`) if present on disk (fails fast if invalid).
         * 3. Bundled classpath resource [DEFAULT_RESOURCE_PATH] (`/default_applinks.json`).
         */
        fun createDefault(
            envProvider: (String) -> String? = System::getenv,
            defaultFilePath: String = DEFAULT_FILE_PATH,
        ): AppLinksService {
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
                    val stream = AppLinksService::class.java.getResourceAsStream(DEFAULT_RESOURCE_PATH)
                        ?: throw IllegalStateException("Missing bundled resource $DEFAULT_RESOURCE_PATH")
                    stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                }
            }
            return fromJson(rawJson)
        }
    }
}
