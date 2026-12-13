package org.multipaz.tools.server

import kotlinx.serialization.Serializable
import java.io.IOException
import java.util.Properties

/**
 * Build-time metadata embedded into the `multipaz-tools/server` artifact.
 *
 * @property version the Multipaz project version string, or `"unknown"` if unavailable.
 * @property gitSha the Git commit SHA built into the artifact, or `"unknown"` if unavailable.
 * @property builtAt the ISO-8601 build or commit timestamp, or `"unknown"` if unavailable.
 */
@Serializable
data class BuildInfo(
    val version: String,
    val gitSha: String,
    val builtAt: String,
) {
    companion object {
        private const val RESOURCE_PATH = "/build-info.properties"
        private const val UNKNOWN = "unknown"

        /**
         * Loads [BuildInfo] from the bundled `build-info.properties` classpath resource.
         *
         * Falls back to `"unknown"` for any missing or unreadable property so health reporting
         * never prevents the server from starting.
         */
        fun load(): BuildInfo {
            val stream = BuildInfo::class.java.getResourceAsStream(RESOURCE_PATH)
                ?: return BuildInfo(version = UNKNOWN, gitSha = UNKNOWN, builtAt = UNKNOWN)
            val props = Properties()
            try {
                stream.reader(Charsets.UTF_8).use { reader ->
                    props.load(reader)
                }
            } catch (_: IOException) {
                return BuildInfo(version = UNKNOWN, gitSha = UNKNOWN, builtAt = UNKNOWN)
            } catch (_: IllegalArgumentException) {
                return BuildInfo(version = UNKNOWN, gitSha = UNKNOWN, builtAt = UNKNOWN)
            }
            return BuildInfo(
                version = props.getProperty("version")?.trim()?.takeIf { it.isNotEmpty() } ?: UNKNOWN,
                gitSha = props.getProperty("gitSha")?.trim()?.takeIf { it.isNotEmpty() } ?: UNKNOWN,
                builtAt = props.getProperty("builtAt")?.trim()?.takeIf { it.isNotEmpty() } ?: UNKNOWN,
            )
        }
    }
}

/**
 * Response payload returned by `GET /healthz`.
 *
 * @property status service health indicator (`"ok"` when serving traffic).
 * @property version the Multipaz project version string.
 * @property gitSha the Git commit SHA embedded at build time.
 * @property builtAt the ISO-8601 build or commit timestamp embedded at build time.
 */
@Serializable
data class HealthResponse(
    val status: String,
    val version: String,
    val gitSha: String,
    val builtAt: String,
)
