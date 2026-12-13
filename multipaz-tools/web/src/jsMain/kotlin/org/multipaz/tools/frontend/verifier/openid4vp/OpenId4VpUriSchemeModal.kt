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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.useIsCompactViewport
import org.multipaz.tools.frontend.verifier.QrCodeSvg
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.fetchRelayPollWithRetry
import org.multipaz.tools.frontend.verifier.validateOpenId4VpScheme
import org.multipaz.tools.frontend.verifier.waitForRetryOrVisibility
import org.multipaz.tools.frontend.wallet.WebWalletBridge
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
import web.cssom.TextAlign
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import kotlin.time.Duration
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

internal fun createOpenId4VpUriSchemeModalComponent(
    resolveOrigin: () -> String = { window.location.origin },
): FC<OpenId4VpUriSchemeModalProps> = FC { props ->
    var phaseText by useState("Initializing temporary relay session...")
    var launchUri by useState("")
    var traceLog by useState<List<String>>(emptyList())
    var errorMsg by useState("")
    var copiedUri by useState(false)
    var showQrOnPhone by useState(false)
    var webWalletEnabled by useState { WebWalletBridge.isWebWalletEnabled() }
    val isPhone = useIsCompactViewport(COMPACT_PHONE_BREAKPOINT_PX)

    useEffectWithCleanup(props.isOpen) {
        if (props.isOpen) {
            webWalletEnabled = WebWalletBridge.isWebWalletEnabled()
        }
        val unsub = WebWalletBridge.subscribe(
            onEnabledChanged = { enabled -> webWalletEnabled = enabled },
            onHandoffUri = {},
        )
        onCleanup {
            unsub()
        }
    }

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
        showQrOnPhone = false

        var cancelled = false

        val job: Job = mainScope.launch {
            runOpenId4VpRelaySession(
                draft = props.draft,
                origin = resolveOrigin(),
                isCancelled = { cancelled },
                onPhaseChange = { phase ->
                    if (!cancelled) {
                        phaseText = phase
                    }
                },
                onLaunchUri = { uri ->
                    if (!cancelled) {
                        launchUri = uri
                    }
                },
                onTrace = { line ->
                    if (!cancelled) {
                        appendTrace(line)
                    }
                },
                onError = { err ->
                    if (!cancelled) {
                        errorMsg = err
                    }
                },
                onPrepareRequest = props.onPrepareRequest,
                onResponseReceived = props.onResponseReceived,
            )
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
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 8.px
            }
        }
        div {
            css {
                width = 100.pct
                maxWidth = 600.px
                maxHeightDvh(92)
                overflowY = Auto.auto
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 16.px
                padding = 20.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    maxWidth = 96.pct
                    padding = 14.px
                    borderRadius = 12.px
                    gap = 10.px
                }
            }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 8.px
                }
                h3 {
                    css { margin = 0.px; fontSize = 16.px; color = Color(VerifierColors.SLATE_100) }
                    +"OpenID4VP Verifier — URI Scheme Relay"
                }
                button {
                    css {
                        flexShrink = number(0.0)
                        minHeight = 32.px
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
                val schemeValid = validateOpenId4VpScheme(props.draft.uriScheme) != null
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
                        onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                            padding = 12.px
                        }
                    }

                    if (isPhone) {
                        div {
                            css {
                                width = 100.pct
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 8.px
                            }
                            if (schemeValid) {
                                if (webWalletEnabled) {
                                    button {
                                        css {
                                            width = 100.pct
                                            padding = Padding(12.px, 16.px)
                                            borderRadius = 8.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.BLUE_500))
                                            background = Color(VerifierColors.BLUE_600)
                                            color = Color("#ffffff")
                                            fontSize = 14.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = { WebWalletBridge.handoffUriToWebWallet(launchUri) }
                                        +"Open in Multipaz Web Wallet →"
                                    }
                                }
                                a {
                                    href = launchUri
                                    css {
                                        width = 100.pct
                                        textAlign = TextAlign.center
                                        padding = Padding(12.px, 16.px)
                                        borderRadius = 8.px
                                        background = Color(VerifierColors.EMERALD_600)
                                        color = Color("#ffffff")
                                        textDecoration = None.none
                                        fontSize = 14.px
                                        fontWeight = FontWeight.bold
                                    }
                                    +"Open in Wallet App →"
                                }
                            }
                            button {
                                css {
                                    width = 100.pct
                                    padding = Padding(10.px, 14.px)
                                    borderRadius = 8.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    background = Color(VerifierColors.SLATE_800)
                                    color = Color(VerifierColors.SKY_400)
                                    fontSize = 13.px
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

                        if (props.draft.uriRequestPassingMode == OpenId4VpUriRequestPassingMode.REQUEST_URI_POST) {
                            span {
                                css { width = 100.pct; fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                                +"Tip: On mobile browsers, request_uri (GET) is most reliable for same-device flows because mobile tabs can pause while the wallet app is active."
                            }
                        }

                        if (launchUri.length <= 2900) {
                            button {
                                css {
                                    width = 100.pct
                                    padding = Padding(8.px, 12.px)
                                    borderRadius = 8.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.SLATE_300)
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                onClick = { showQrOnPhone = !showQrOnPhone }
                                +if (showQrOnPhone) "Hide QR Code" else "📱 Show QR Code (for another device)"
                            }
                        }
                    }

                    if (!isPhone || showQrOnPhone) {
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
                                    maxWidth = 100.pct
                                }
                                QrCodeSvg {
                                    content = launchUri
                                    sizePx = 230
                                }
                            }
                        }
                    }

                    if (!isPhone) {
                        div {
                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.center }
                            if (schemeValid) {
                                if (webWalletEnabled) {
                                    button {
                                        css {
                                            padding = Padding(8.px, 16.px)
                                            borderRadius = 8.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.BLUE_500))
                                            background = Color(VerifierColors.BLUE_600)
                                            color = Color("#ffffff")
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = { WebWalletBridge.handoffUriToWebWallet(launchUri) }
                                        +"Open in Multipaz Web Wallet →"
                                    }
                                }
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

val OpenId4VpUriSchemeModal: FC<OpenId4VpUriSchemeModalProps> =
    createOpenId4VpUriSchemeModalComponent()

/**
 * Builds a plain JS [RequestInit] containing only explicitly supplied fields so Kotlin/JS
 * wrappers do not populate omitted Fetch dictionary keys (such as `cache`) with `null`.
 */
internal fun buildOpenId4VpRelayRequestInit(
    method: String,
    headers: Headers? = null,
    body: String? = null,
): RequestInit {
    val init = js("({})").unsafeCast<RequestInit>()
    init.method = method
    if (headers != null) {
        init.headers = headers
    }
    if (body != null) {
        init.body = body
    }
    return init
}

private suspend fun deleteSessionBestEffort(sid: String, token: String) {
    try {
        window.fetch(
            "/api/openid4vp/sessions/$sid",
            buildOpenId4VpRelayRequestInit(
                method = "DELETE",
                headers = Headers().apply { set("Authorization", "Bearer $token") },
            ),
        ).await()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
    }
}

/**
 * Executes an OpenID4VP URI scheme relay session against `/api/openid4vp/sessions`, staging the
 * request object or negotiating `request_uri_method=post` until a `direct_post` response arrives.
 */
internal suspend fun runOpenId4VpRelaySession(
    draft: OpenId4VpRequestDraft,
    origin: String,
    isCancelled: () -> Boolean,
    onPhaseChange: (String) -> Unit,
    onLaunchUri: (String) -> Unit,
    onTrace: (String) -> Unit,
    onError: (String) -> Unit,
    onPrepareRequest: suspend (responseUri: String) -> OpenId4VpPreparedLiveSession,
    onResponseReceived: (
        params: Map<String, String>,
        authorizationRequest: AuthorizationRequest,
        encPrivateKeys: List<OpenId4VpSessionEncryptionKey>,
        negotiationTrace: OpenId4VpNegotiationTrace,
    ) -> Unit,
    retryDelay: suspend (Duration) -> Unit = ::waitForRetryOrVisibility,
) {
    var activeSessionId: String? = null
    var activeBrowserToken: String? = null
    var preparedSession: OpenId4VpPreparedLiveSession? = null
    var preparedEncKeys: List<OpenId4VpSessionEncryptionKey> = emptyList()
    var transferredEncKeyToVerifier = false
    val sessionEvents = mutableListOf<String>()
    var lastWalletNonce: String? = null
    var lastWalletMetadataRaw: String? = null
    var pollPausedNoticeLogged = false
    var waitingAfterPause = false

    fun recordTrace(line: String) {
        sessionEvents += line
        onTrace(line)
    }

    try {
        val passingMode = draft.uriRequestPassingMode
        val cleanScheme = validateOpenId4VpScheme(draft.uriScheme)
            ?: throw IllegalArgumentException("Invalid URI scheme '${draft.uriScheme}'")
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
            buildOpenId4VpRelayRequestInit(
                method = "POST",
                headers = Headers().apply { set("Content-Type", "application/json") },
                body = createReqJson,
            ),
        ).await()
        if (!createResp.ok) {
            throw IllegalStateException("Relay rejected session creation (HTTP ${createResp.status})")
        }
        val createObj = Json.parseToJsonElement(createResp.text().await()).jsonObject
        val sessionId = (createObj["sessionId"] as? JsonPrimitive)?.contentOrNull
            ?: throw IllegalStateException("Missing sessionId in relay response")
        val browserToken = (createObj["browserToken"] as? JsonPrimitive)?.contentOrNull
            ?: throw IllegalStateException("Missing browserToken in relay response")
        val expiresAtEpochMs = (createObj["expiresAtEpochMs"] as? JsonPrimitive)?.longOrNull
        activeSessionId = sessionId
        activeBrowserToken = browserToken

        val responseUri = "$origin/api/openid4vp/s/$sessionId/response"
        val requestUri = "$origin/api/openid4vp/s/$sessionId/request"

        recordTrace("Session $sessionId created (mode=${passingMode.serverMode}).")
        val prepared = onPrepareRequest(responseUri)
        preparedSession = prepared
        preparedEncKeys = prepared.encryptionPrivateKeys
        var effectiveAuthRequest = prepared.authorizationRequest
        if (isCancelled()) return

        if (passingMode.serverMode == "get") {
            val jwt = requireNotNull(effectiveAuthRequest.requestJwt) {
                "Signed Request Object JWT required for GET request_uri mode"
            }
            val stageResp = window.fetch(
                "/api/openid4vp/sessions/$sessionId/request-object",
                buildOpenId4VpRelayRequestInit(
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
        if (isCancelled()) return
        var waitingPhaseLabel = "Waiting for wallet scan or app launch..."
        onLaunchUri(builtLaunchUri)
        onPhaseChange(waitingPhaseLabel)

        // Poll relay events until direct_post response arrives or session closes
        while (currentCoroutineContext().isActive && !isCancelled()) {
            val pollResult = fetchRelayPollWithRetry(
                url = "/api/openid4vp/sessions/$sessionId/poll",
                headers = Headers().apply {
                    set("Authorization", "Bearer $browserToken")
                },
                expiresAtEpochMs = expiresAtEpochMs,
                isCancelled = isCancelled,
                retryDelay = retryDelay,
                onRetryNotice = {
                    waitingAfterPause = true
                    if (!isCancelled()) {
                        onPhaseChange("Connection paused while switching apps; reconnecting...")
                        if (!pollPausedNoticeLogged) {
                            pollPausedNoticeLogged = true
                            recordTrace("Poll paused (e.g., tab backgrounded); reconnecting...")
                        }
                    }
                },
            ) ?: break
            if (!pollResult.ok) {
                throw IllegalStateException("Relay poll terminated (HTTP ${pollResult.statusCode})")
            }
            if (waitingAfterPause) {
                waitingAfterPause = false
                onPhaseChange(waitingPhaseLabel)
            }
            val pollObj = Json.parseToJsonElement(pollResult.body).jsonObject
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
                    onPhaseChange("Negotiating request_uri POST with wallet...")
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
                            expiresIn = if (draft.includeExpiration) {
                                draft.expiresInSeconds.coerceIn(30, 86_400).seconds
                            } else {
                                null
                            },
                            audience = draft.audience.trim().ifBlank { null },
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
                        buildOpenId4VpRelayRequestInit(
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
                    val errOut = (replyBodyJson["error"] as? JsonPrimitive)?.contentOrNull
                    if (errOut != null) {
                        recordTrace("Sent error '$errOut' back to wallet.")
                    } else {
                        recordTrace("Delivered signed Request Object bound to wallet_nonce.")
                        waitingPhaseLabel = "Waiting for wallet response at response_uri..."
                        onPhaseChange(waitingPhaseLabel)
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
                    deleteSessionBestEffort(sessionId, browserToken)
                    activeSessionId = null
                    if (isCancelled()) return
                    transferredEncKeyToVerifier = true
                    onResponseReceived(
                        event.responseParams,
                        effectiveAuthRequest,
                        preparedEncKeys,
                        trace,
                    )
                    return
                }
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        if (!isCancelled()) {
            onError(e.message ?: e.toString())
            onPhaseChange("Session Failed")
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

private fun parseStringParamMap(obj: JsonObject?): Map<String, String> {
    if (obj == null) return emptyMap()
    val result = linkedMapOf<String, String>()
    for ((key, value) in obj) {
        val str = (value as? JsonPrimitive)?.contentOrNull ?: continue
        result[key] = str
    }
    return result
}

private fun parseWalletEvent(obj: JsonObject): RelayWalletEventParsed? {
    val eventId = (obj["eventId"] as? JsonPrimitive)?.contentOrNull ?: return null
    val kind = (obj["kind"] as? JsonPrimitive)?.contentOrNull ?: return null
    return RelayWalletEventParsed(
        eventId = eventId,
        kind = kind,
        walletMetadata = (obj["walletMetadata"] as? JsonPrimitive)?.contentOrNull,
        walletNonce = (obj["walletNonce"] as? JsonPrimitive)?.contentOrNull,
        rawPostParams = parseStringParamMap(obj["rawPostParams"] as? JsonObject),
        responseParams = parseStringParamMap(obj["responseParams"] as? JsonObject),
    )
}
