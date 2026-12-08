@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.await
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.verifier.QrCodeSvg
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.validateOpenId4VpScheme
import org.multipaz.verification.VerifierIdentity
import org.w3c.fetch.Headers
import org.w3c.fetch.RequestInit
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.useEffectWithCleanup
import react.useState
import web.cssom.AlignItems
import web.cssom.Auto
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.Padding
import web.cssom.Position
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import kotlin.time.Duration.Companion.seconds

external interface OpenId4VpUriSchemeModalProps : Props {
    var isOpen: Boolean
    var draft: OpenId4VpRequestDraft
    var onPrepareRequest: suspend (responseUri: String) -> OpenId4VpPreparedLiveSession
    var onResponseReceived: (
        params: Map<String, String>,
        authorizationRequest: AuthorizationRequest,
        encPrivateKeys: List<OpenId4VpSessionEncryptionKey>,
        negotiationTrace: OpenId4VpNegotiationTrace,
    ) -> Unit
    var onClose: () -> Unit
}

/**
 * Live cryptographic session artifacts allocated once a relay `sessionId` is known.
 */
data class OpenId4VpPreparedLiveSession(
    val authorizationRequest: AuthorizationRequest,
    val signerIdentity: VerifierIdentity,
    val encryptionPrivateKeys: List<OpenId4VpSessionEncryptionKey>,
    val releaseSigningKeys: suspend () -> Unit = {},
)

private data class RelayWalletEventParsed(
    val eventId: String,
    val kind: String,
    val walletMetadata: String?,
    val walletNonce: String?,
    val rawPostParams: Map<String, String>,
    val responseParams: Map<String, String>,
)

val OpenId4VpUriSchemeModal: FC<OpenId4VpUriSchemeModalProps> = FC { props ->
    var phaseText by useState("Initializing temporary relay session...")
    var launchUri by useState("")
    var traceLog by useState<List<String>>(emptyList())
    var errorMsg by useState("")
    var copiedUri by useState(false)

    fun appendTrace(line: String) {
        traceLog = (traceLog + line).takeLast(12)
    }

    useEffectWithCleanup(props.isOpen) {
        if (!props.isOpen) {
            onCleanup {}
            return@useEffectWithCleanup
        }

        phaseText = "Allocating zero-knowledge relay session..."
        launchUri = ""
        traceLog = emptyList()
        errorMsg = ""
        copiedUri = false

        var activeSessionId: String? = null
        var activeBrowserToken: String? = null
        var preparedSession: OpenId4VpPreparedLiveSession? = null
        var preparedEncKeys: List<OpenId4VpSessionEncryptionKey> = emptyList()
        var transferredEncKeyToVerifier = false
        var cancelled = false
        val sessionEvents = mutableListOf<String>()
        var lastWalletNonce: String? = null
        var lastWalletMetadataRaw: String? = null

        fun recordTrace(line: String) {
            sessionEvents += line
            appendTrace(line)
        }

        suspend fun deleteSessionBestEffort(sid: String, token: String) {
            try {
                window.fetch(
                    "/api/openid4vp/sessions/$sid",
                    RequestInit(
                        method = "DELETE",
                        headers = Headers().apply { set("Authorization", "Bearer $token") },
                    ),
                ).await()
            } catch (_: Throwable) {
            }
        }

        val job: Job = mainScope.launch {
            try {
                val passingMode = props.draft.uriRequestPassingMode
                val cleanScheme = validateOpenId4VpScheme(props.draft.uriScheme)
                    ?: throw IllegalArgumentException("Invalid URI scheme '${props.draft.uriScheme}'")
                val origin = window.location.origin
                if (!origin.startsWith("https://", ignoreCase = true)) {
                    throw IllegalStateException(
                        "OpenID4VP URI Scheme (direct_post) requires an HTTPS origin for request_uri and " +
                            "response_uri (current origin: $origin). Serve multipaz-tools over HTTPS to run " +
                            "live URI Scheme sessions."
                    )
                }

                val createReqJson = buildJsonObject {
                    put("mode", passingMode.serverMode)
                }.toString()
                val createResp = window.fetch(
                    "/api/openid4vp/sessions",
                    RequestInit(
                        method = "POST",
                        headers = Headers().apply { set("Content-Type", "application/json") },
                        body = createReqJson,
                    ),
                ).await()
                if (!createResp.ok) {
                    throw IllegalStateException("Relay rejected session creation (HTTP ${createResp.status})")
                }
                val createObj = Json.parseToJsonElement(createResp.text().await()).jsonObject
                val sessionId = createObj["sessionId"]?.jsonPrimitive?.content
                    ?: throw IllegalStateException("Missing sessionId in relay response")
                val browserToken = createObj["browserToken"]?.jsonPrimitive?.content
                    ?: throw IllegalStateException("Missing browserToken in relay response")
                activeSessionId = sessionId
                activeBrowserToken = browserToken

                val responseUri = "$origin/api/openid4vp/s/$sessionId/response"
                val requestUri = "$origin/api/openid4vp/s/$sessionId/request"

                recordTrace("Session $sessionId created (mode=${passingMode.serverMode}).")
                val prepared = props.onPrepareRequest(responseUri)
                preparedSession = prepared
                preparedEncKeys = prepared.encryptionPrivateKeys
                var effectiveAuthRequest = prepared.authorizationRequest

                if (passingMode.serverMode == "get") {
                    val jwt = requireNotNull(effectiveAuthRequest.requestJwt) {
                        "Signed Request Object JWT required for GET request_uri mode"
                    }
                    val stageResp = window.fetch(
                        "/api/openid4vp/sessions/$sessionId/request-object",
                        RequestInit(
                            method = "PUT",
                            headers = Headers().apply {
                                set("Content-Type", "application/json")
                                set("Authorization", "Bearer $browserToken")
                            },
                            body = buildJsonObject { put("requestJwt", jwt) }.toString(),
                        ),
                    ).await()
                    if (!stageResp.ok) {
                        throw IllegalStateException("Failed to stage Request Object (HTTP ${stageResp.status})")
                    }
                    recordTrace("Signed Request Object staged at $requestUri.")
                }

                val builtLaunchUri = when (passingMode) {
                    OpenId4VpUriRequestPassingMode.BY_VALUE ->
                        buildByValueOpenId4VpUri(effectiveAuthRequest, scheme = cleanScheme)
                    else ->
                        effectiveAuthRequest.buildAuthorizationRequestUri(
                            requestUri = requestUri,
                            requestUriMethod = passingMode.requestUriMethod,
                            scheme = cleanScheme,
                        )
                }
                if (cancelled) return@launch
                launchUri = builtLaunchUri
                phaseText = "Waiting for wallet scan or app launch..."

                // Poll relay events until direct_post response arrives or session closes
                while (isActive && !cancelled) {
                    val pollResp = window.fetch(
                        "/api/openid4vp/sessions/$sessionId/poll",
                        RequestInit(
                            method = "GET",
                            headers = Headers().apply {
                                set("Authorization", "Bearer $browserToken")
                            },
                        ),
                    ).await()
                    if (!pollResp.ok) {
                        throw IllegalStateException("Relay poll terminated (HTTP ${pollResp.status})")
                    }
                    val pollObj = Json.parseToJsonElement(pollResp.text().await()).jsonObject
                    val closed = pollObj["closed"]?.jsonPrimitive?.booleanOrNull ?: false
                    if (closed) {
                        throw IllegalStateException("Relay session was closed")
                    }
                    val timeout = pollObj["timeout"]?.jsonPrimitive?.booleanOrNull ?: false
                    if (timeout) continue
                    val eventObj = pollObj["event"] as? JsonObject ?: continue
                    val event = parseWalletEvent(eventObj) ?: continue

                    when (event.kind) {
                        "request_uri_post" -> {
                            phaseText = "Negotiating request_uri POST with wallet..."
                            lastWalletNonce = event.walletNonce
                            lastWalletMetadataRaw = event.walletMetadata
                            recordTrace("Received request_uri POST (wallet_nonce=${event.walletNonce ?: "<none>"}).")
                            if (!event.walletMetadata.isNullOrBlank()) {
                                recordTrace("wallet_metadata: ${event.walletMetadata.take(180)}")
                            }
                            val replyBodyJson: JsonObject = try {
                                val tailored = prepared.authorizationRequest.forRequestUriPost(
                                    verifierIdentity = prepared.signerIdentity,
                                    postedData = event.rawPostParams,
                                    expiresIn = if (props.draft.includeExpiration) {
                                        props.draft.expiresInSeconds.coerceIn(30, 86_400).seconds
                                    } else {
                                        null
                                    },
                                    audience = props.draft.audience.trim().ifBlank { null },
                                )
                                effectiveAuthRequest = tailored
                                buildJsonObject {
                                    put("eventId", event.eventId)
                                    put("requestJwt", requireNotNull(tailored.requestJwt))
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Error) {
                                throw e
                            } catch (e: Exception) {
                                buildJsonObject {
                                    put("eventId", event.eventId)
                                    put("error", "invalid_wallet_metadata")
                                    put("errorDescription", e.message ?: "Wallet metadata rejected")
                                }
                            }
                            val replyResp = window.fetch(
                                "/api/openid4vp/sessions/$sessionId/request-object",
                                RequestInit(
                                    method = "POST",
                                    headers = Headers().apply {
                                        set("Content-Type", "application/json")
                                        set("Authorization", "Bearer $browserToken")
                                    },
                                    body = replyBodyJson.toString(),
                                ),
                            ).await()
                            if (!replyResp.ok) {
                                throw IllegalStateException("Failed to deliver negotiated Request Object (HTTP ${replyResp.status})")
                            }
                            val errOut = replyBodyJson["error"]?.jsonPrimitive?.content
                            if (errOut != null) {
                                recordTrace("Sent error '$errOut' back to wallet.")
                            } else {
                                recordTrace("Delivered signed Request Object bound to wallet_nonce.")
                                phaseText = "Waiting for wallet response at response_uri..."
                            }
                        }
                        "direct_post_response" -> {
                            recordTrace("Received direct_post submission at response_uri.")
                            val trace = buildOpenId4VpNegotiationTrace(
                                requestPassingMode = passingMode.label,
                                walletNonce = lastWalletNonce,
                                walletMetadataRaw = lastWalletMetadataRaw,
                                events = sessionEvents.toList(),
                            )
                            transferredEncKeyToVerifier = true
                            deleteSessionBestEffort(sessionId, browserToken)
                            activeSessionId = null
                            props.onResponseReceived(
                                event.responseParams,
                                effectiveAuthRequest,
                                preparedEncKeys,
                                trace,
                            )
                            return@launch
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                if (!cancelled) {
                    errorMsg = e.message ?: e.toString()
                    phaseText = "Session Failed"
                }
            } finally {
                withContext(NonCancellable) {
                    val sid = activeSessionId
                    val tok = activeBrowserToken
                    if (sid != null && tok != null) {
                        deleteSessionBestEffort(sid, tok)
                    }
                    runCatching { preparedSession?.releaseSigningKeys?.invoke() }
                    if (!transferredEncKeyToVerifier) {
                        preparedEncKeys.forEach { key -> runCatching { key.privateKey.close() } }
                    }
                }
            }
        }

        onCleanup {
            cancelled = true
            job.cancel()
        }
    }

    if (!props.isOpen) return@FC

    div {
        css {
            position = Position.fixed
            top = 0.px
            left = 0.px
            right = 0.px
            bottom = 0.px
            background = Color("rgba(2, 6, 23, 0.78)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
            zIndex = integer(1000)
        }
        div {
            css {
                width = 100.pct
                maxWidth = 600.px
                maxHeight = 90.vh
                overflowY = Auto.auto
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 16.px
                padding = 20.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                h3 {
                    css { margin = 0.px; fontSize = 16.px; color = Color(VerifierColors.SLATE_100) }
                    +"OpenID4VP Verifier — URI Scheme Relay"
                }
                button {
                    css {
                        padding = Padding(4.px, 10.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_300)
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"Close"
                }
            }

            p {
                css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }
                +phaseText
            }

            if (errorMsg.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 12.px
                        color = Color("#fecaca")
                    }
                    +errorMsg
                }
            }

            if (launchUri.isNotEmpty()) {
                val qrTooDense = launchUri.length > 1800
                div {
                    css {
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        alignItems = AlignItems.center
                        gap = 10.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 12.px
                        padding = 14.px
                    }
                    if (qrTooDense) {
                        span {
                            css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                            +"Notice: Signed request= by value URI is ${launchUri.length} chars; if scanner struggles, use same-device launch link or copy."
                        }
                    }
                    if (launchUri.length <= 2900) {
                        div {
                            css {
                                background = Color("#ffffff")
                                padding = 10.px
                                borderRadius = 10.px
                            }
                            QrCodeSvg {
                                content = launchUri
                                sizePx = 230
                            }
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.center }
                        if (validateOpenId4VpScheme(props.draft.uriScheme) != null) {
                            a {
                                href = launchUri
                                css {
                                    padding = Padding(8.px, 16.px)
                                    borderRadius = 8.px
                                    background = Color(VerifierColors.EMERALD_600)
                                    color = Color("#ffffff")
                                    textDecoration = None.none
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                }
                                +"Open in Wallet App →"
                            }
                        }
                        button {
                            css {
                                padding = Padding(8.px, 14.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                window.navigator.clipboard.writeText(launchUri)
                                copiedUri = true
                                window.setTimeout({ copiedUri = false }, 1500)
                            }
                            +if (copiedUri) "Copied!" else "Copy URI"
                        }
                    }
                    pre {
                        css {
                            margin = 0.px
                            width = 100.pct
                            maxHeight = 90.px
                            overflowY = Auto.auto
                            padding = 8.px
                            background = Color(VerifierColors.SLATE_900)
                            borderRadius = 6.px
                            fontSize = 10.px
                            fontFamily = FontFamily.monospace
                            color = Color(VerifierColors.SLATE_400)
                            whiteSpace = WhiteSpace.preWrap
                            wordBreak = WordBreak.breakAll
                        }
                        +launchUri
                    }
                }
            }

            if (traceLog.isNotEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 8.px
                        padding = 10.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 4.px
                    }
                    span {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }
                        +"Relay Protocol Trace (zero-knowledge server relay, memory-only)"
                    }
                    traceLog.forEachIndexed { idx, line ->
                        span {
                            key = "trace-$idx"
                            css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); wordBreak = WordBreak.breakAll }
                            +"• $line"
                        }
                    }
                }
            }
        }
    }
}

private fun parseWalletEvent(obj: JsonObject): RelayWalletEventParsed? {
    val eventId = obj["eventId"]?.jsonPrimitive?.content ?: return null
    val kind = obj["kind"]?.jsonPrimitive?.content ?: return null
    val rawPostParams = (obj["rawPostParams"] as? JsonObject)?.mapValues { (_, v) ->
        v.jsonPrimitive.content
    } ?: emptyMap()
    val responseParams = (obj["responseParams"] as? JsonObject)?.mapValues { (_, v) ->
        v.jsonPrimitive.content
    } ?: emptyMap()
    return RelayWalletEventParsed(
        eventId = eventId,
        kind = kind,
        walletMetadata = obj["walletMetadata"]?.takeIf { it is kotlinx.serialization.json.JsonPrimitive }?.jsonPrimitive?.content,
        walletNonce = obj["walletNonce"]?.takeIf { it is kotlinx.serialization.json.JsonPrimitive }?.jsonPrimitive?.content,
        rawPostParams = rawPostParams,
        responseParams = responseParams,
    )
}
