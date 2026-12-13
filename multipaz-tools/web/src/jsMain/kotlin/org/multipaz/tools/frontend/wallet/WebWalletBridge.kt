@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.wallet

import kotlinx.browser.window
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.multipaz.mdoc.engagement.ReaderEngagement
import kotlin.js.JsAny
import kotlin.js.js
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

/**
 * Classification of an incoming URI or QR payload handled by the Web Wallet.
 */
enum class WalletUriKind {
    /** ISO/IEC 18013-7 Annex A (`mdoc://...`). */
    MDOC_ANNEX_A,

    /** OpenID4VP URI scheme (`openid4vp://`, `openidvp://`, `mdoc-openid4vp://`, `haip-vp://`, `eudi-openid4vp://`). */
    OPENID4VP,

    /** ISO/IEC 18013-5 2nd Edition Reader QR (`mdocreader:...`). */
    MDOC_READER_QR,
}

private data class WalletHandoffRecord(
    val uri: String,
    val expiresAtEpochMs: Long,
)

private external interface JsBroadcastChannel : JsAny {
    fun postMessage(message: String)
    fun close()
    var onmessage: ((JsAny) -> Unit)?
}

private fun createBroadcastChannelOrNull(name: String): JsBroadcastChannel? {
    val supported = js("typeof BroadcastChannel !== 'undefined'") as Boolean
    if (!supported) {
        return null
    }
    return try {
        val channel = js("new BroadcastChannel(name)")
        channel.unsafeCast<JsBroadcastChannel>()
    } catch (_: Exception) {
        null
    }
}

private fun extractMessageDataString(event: JsAny): String? {
    val raw = event.asDynamic().data
    return raw as? String
}

/**
 * Browser storage, URI validation, and cross-tab handoff helpers for the opt-in Web Wallet.
 */
object WebWalletBridge {
    private const val KEY_ENABLED = "multipaz_tools_web_wallet_enabled"
    private const val KEY_HANDOFF = "multipaz_tools_web_wallet_handoff"
    private const val KEY_EXTERNAL_RELAY = "multipaz_tools_web_wallet_external_relay"
    internal const val WALLET_BROADCAST_CHANNEL = "multipaz-tools-web-wallet"
    internal val HANDOFF_TTL = 15.seconds
    internal const val MAX_WALLET_URI_LENGTH = 64 * 1024

    private const val MSG_STATE_CHANGED_PREFIX = "wallet_state:"
    private const val MSG_HANDOFF_PREFIX = "wallet_handoff:"

    private val handoffJson = Json { ignoreUnknownKeys = true }

    private val OPENID4VP_SCHEMES = setOf(
        "openid4vp",
        "openidvp",
        "mdoc-openid4vp",
        "haip-vp",
        "eudi-openid4vp",
    )

    /**
     * Returns `true` if the user has explicitly opted in to enable the browser Web Wallet.
     */
    fun isWebWalletEnabled(): Boolean = try {
        window.localStorage.getItem(KEY_ENABLED) == "true"
    } catch (_: Exception) {
        false
    }

    /**
     * Persists the opt-in [enabled] preference and broadcasts the change across same-origin tabs.
     */
    fun setWebWalletEnabled(enabled: Boolean) {
        try {
            if (enabled) {
                window.localStorage.setItem(KEY_ENABLED, "true")
            } else {
                window.localStorage.removeItem(KEY_ENABLED)
                window.localStorage.removeItem(KEY_HANDOFF)
                window.localStorage.removeItem(KEY_EXTERNAL_RELAY)
            }
        } catch (_: Exception) {
        }
        postBroadcastMessage("$MSG_STATE_CHANGED_PREFIX$enabled")
    }

    /**
     * Returns `true` if the user opted in to relaying cross-origin verifier requests through `/api/wallet/http-relay`.
     */
    fun isExternalRelayEnabled(): Boolean = try {
        window.localStorage.getItem(KEY_EXTERNAL_RELAY) == "true"
    } catch (_: Exception) {
        false
    }

    /**
     * Persists whether the external verifier CORS relay toggle is [enabled].
     */
    fun setExternalRelayEnabled(enabled: Boolean) {
        try {
            if (enabled) {
                window.localStorage.setItem(KEY_EXTERNAL_RELAY, "true")
            } else {
                window.localStorage.removeItem(KEY_EXTERNAL_RELAY)
            }
        } catch (_: Exception) {
        }
    }

    /**
     * Normalizes and validates an incoming URI or QR payload for the Web Wallet.
     *
     * Maps `web+mdoc://`, `web+openid4vp://`, `web+openidvp://`, and `web+mdocreader:` protocol
     * handler prefixes back to their standard schemes, bounds maximum length, and rejects dangerous
     * or unsupported schemes (such as `javascript:`, `data:`, `http:`, `https:`, or `file:`).
     *
     * @throws IllegalArgumentException if [raw] is empty, oversized, contains forbidden control
     *   characters, or uses an unsupported URI scheme.
     */
    fun normalizeIncomingWalletUri(raw: String): String {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty()) { "URI must not be empty" }
        require(trimmed.length <= MAX_WALLET_URI_LENGTH) {
            "URI exceeds maximum length ($MAX_WALLET_URI_LENGTH characters)"
        }
        require(trimmed.none { it.code < 0x20 || it.code == 0x7F }) {
            "URI must not contain control characters"
        }

        val normalized = when {
            trimmed.startsWith("web+mdoc://", ignoreCase = true) ->
                "mdoc://" + trimmed.substring("web+mdoc://".length)
            trimmed.startsWith("web+openid4vp://", ignoreCase = true) ->
                "openid4vp://" + trimmed.substring("web+openid4vp://".length)
            trimmed.startsWith("web+openidvp://", ignoreCase = true) ->
                "openidvp://" + trimmed.substring("web+openidvp://".length)
            trimmed.startsWith("web+mdocreader:", ignoreCase = true) ->
                ReaderEngagement.QR_URI_PREFIX + trimmed.substring("web+mdocreader:".length)
            else -> trimmed
        }

        classifyWalletUri(normalized)
        return normalized
    }

    /**
     * Classifies an already-trimmed/normalized [uri] into a supported [WalletUriKind].
     *
     * @throws IllegalArgumentException if [uri] does not match any supported wallet scheme.
     */
    fun classifyWalletUri(uri: String): WalletUriKind {
        val lower = uri.lowercase()
        if (lower.startsWith("mdoc:") && !lower.startsWith("mdoc://") && !lower.startsWith(ReaderEngagement.QR_URI_PREFIX)) {
            throw IllegalArgumentException(
                "Received a device engagement QR ('mdoc:...'). To scan a reader's QR over BLE, " +
                    "use a Reader QR ('mdocreader:...') or open Proximity BLE -> Show Device QR."
            )
        }
        if (lower.startsWith(ReaderEngagement.QR_URI_PREFIX)) {
            require(!lower.startsWith("${ReaderEngagement.QR_URI_PREFIX}//")) {
                "Invalid Reader QR URI: must start with '${ReaderEngagement.QR_URI_PREFIX}' without '//'"
            }
            val payload = uri.substring(ReaderEngagement.QR_URI_PREFIX.length)
            require(payload.isNotEmpty()) { "Reader QR URI payload must not be empty" }
            return WalletUriKind.MDOC_READER_QR
        }
        val schemeSep = uri.indexOf("://")
        require(schemeSep > 0) {
            "Unsupported URI format. Expected mdoc://, openid4vp://, openidvp://, or mdocreader:"
        }
        val scheme = uri.substring(0, schemeSep).lowercase()
        return when {
            scheme == "mdoc" -> WalletUriKind.MDOC_ANNEX_A
            scheme in OPENID4VP_SCHEMES -> WalletUriKind.OPENID4VP
            else -> throw IllegalArgumentException(
                "Unsupported URI scheme '$scheme://'. Expected mdoc://, openid4vp://, openidvp://, or mdocreader:"
            )
        }
    }

    /**
     * Hands off [uri] from another `multipaz-tools` page (such as `/verifier` or `/verifier-openid4vp`)
     * to `/wallet`, broadcasting to an active wallet tab and opening/focusing `/wallet`.
     *
     * @return `true` if [uri] was valid and handed off, or `false` if [uri] failed validation.
     */
    fun handoffUriToWebWallet(
        uri: String,
        nowMs: Long = Clock.System.now().toEpochMilliseconds(),
    ): Boolean {
        val normalized = try {
            normalizeIncomingWalletUri(uri)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val expiresAtMs = nowMs + HANDOFF_TTL.inWholeMilliseconds
        val record = Json.encodeToString(
            buildJsonObject {
                put("uri", normalized)
                put("expiresAtEpochMs", expiresAtMs)
            }
        )
        try {
            window.localStorage.setItem(KEY_HANDOFF, record)
        } catch (_: Exception) {
        }
        postBroadcastMessage("$MSG_HANDOFF_PREFIX$normalized")
        try {
            window.open("/wallet", "multipaz-tools-web-wallet")
        } catch (_: Exception) {
        }
        return true
    }

    /**
     * Reads and immediately removes any pending unexpired handoff URI from `localStorage`.
     */
    fun consumePendingHandoffUri(
        nowMs: Long = Clock.System.now().toEpochMilliseconds(),
    ): String? {
        val raw = try {
            val item = window.localStorage.getItem(KEY_HANDOFF)
            window.localStorage.removeItem(KEY_HANDOFF)
            item
        } catch (_: Exception) {
            null
        } ?: return null

        val parsed = try {
            val obj = handoffJson.parseToJsonElement(raw).jsonObject
            val storedUri = obj["uri"]?.jsonPrimitive?.contentOrNull ?: return null
            val expiresAtEpochMs = obj["expiresAtEpochMs"]?.jsonPrimitive?.longOrNull ?: return null
            WalletHandoffRecord(uri = storedUri, expiresAtEpochMs = expiresAtEpochMs)
        } catch (_: Exception) {
            return null
        }
        if (nowMs > parsed.expiresAtEpochMs) {
            return null
        }
        return try {
            normalizeIncomingWalletUri(parsed.uri)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Extracts and validates the `handlerUri` query parameter when `/wallet` is invoked via
     * `navigator.registerProtocolHandler`.
     */
    fun extractHandlerUriFromSearch(search: String): String? {
        if (search.isBlank()) return null
        val query = search.removePrefix("?")
        for (pair in query.split("&")) {
            val eqIdx = pair.indexOf('=')
            if (eqIdx <= 0) continue
            val key = decodeUriComponent(pair.substring(0, eqIdx))
            if (key == "handlerUri") {
                val rawValue = decodeUriComponent(pair.substring(eqIdx + 1)) ?: return null
                return try {
                    normalizeIncomingWalletUri(rawValue)
                } catch (_: IllegalArgumentException) {
                    null
                }
            }
        }
        return null
    }

    /**
     * Registers a cross-tab listener for Web Wallet opt-in changes and URI handoffs, returning
     * an unsubscribe callback.
     */
    fun subscribe(
        onEnabledChanged: (Boolean) -> Unit,
        onHandoffUri: (String) -> Unit,
    ): () -> Unit {
        val channel = createBroadcastChannelOrNull(WALLET_BROADCAST_CHANNEL)
        channel?.onmessage = { event ->
            val msg = extractMessageDataString(event)
            if (msg != null) {
                when {
                    msg.startsWith(MSG_STATE_CHANGED_PREFIX) -> {
                        val enabled = msg.removePrefix(MSG_STATE_CHANGED_PREFIX) == "true"
                        onEnabledChanged(enabled)
                    }
                    msg.startsWith(MSG_HANDOFF_PREFIX) -> {
                        val rawUri = msg.removePrefix(MSG_HANDOFF_PREFIX)
                        try {
                            val normalized = normalizeIncomingWalletUri(rawUri)
                            consumePendingHandoffUri()
                            onHandoffUri(normalized)
                        } catch (_: IllegalArgumentException) {
                        }
                    }
                }
            }
        }

        val storageListener: (org.w3c.dom.events.Event) -> Unit = { event ->
            val key = event.asDynamic().key as? String
            if (key == KEY_ENABLED) {
                onEnabledChanged(isWebWalletEnabled())
            } else if (key == KEY_HANDOFF) {
                consumePendingHandoffUri()?.let(onHandoffUri)
            }
        }
        window.addEventListener("storage", storageListener)

        return {
            window.removeEventListener("storage", storageListener)
            try {
                channel?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun postBroadcastMessage(message: String) {
        val channel = createBroadcastChannelOrNull(WALLET_BROADCAST_CHANNEL) ?: return
        try {
            channel.postMessage(message)
        } catch (_: Exception) {
        } finally {
            try {
                channel.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun decodeUriComponent(raw: String): String? = try {
        val plusAsSpace = raw.replace('+', ' ')
        js("decodeURIComponent").unsafeCast<(String) -> String>()(plusAsSpace)
    } catch (_: Exception) {
        null
    }
}
