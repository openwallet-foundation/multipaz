@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.wallet

import emotion.react.css
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.verifier.VerifierColors
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useEffect
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.Padding
import web.cssom.TextDecoration
import web.cssom.pct
import web.cssom.px
import web.html.HTMLTextAreaElement
import web.html.InputType

external interface WalletUriPresentmentPanelProps : Props {
    var runtime: WebWalletRuntime
    var presentmentSource: SimplePresentmentSource
    var pendingUri: String?
    var onConsumePendingUri: () -> Unit
    var onForwardReaderQrUri: (String) -> Unit
    var onLogEvent: (String) -> Unit
    var onHttpTrace: (WalletHttpTraceEntry) -> Unit
    var externalRelayEnabled: Boolean
    var onSetExternalRelayEnabled: (Boolean) -> Unit
}

/**
 * URI Scheme presentment panel handling `mdoc://`, `openid4vp://`, `openidvp://`,
 * `mdoc-openid4vp://`, `haip-vp://`, `eudi-openid4vp://`, and `web+*` protocol handoffs via
 * [uriSchemePresentment].
 */
val WalletUriPresentmentPanel = FC<WalletUriPresentmentPanelProps> { props ->
    var uriInput by useState("")
    var running by useState(false)
    var statusText by useState<String?>(null)
    var errorText by useState<String?>(null)
    var needsExternalRelayPrompt by useState(false)
    var redirectUriResult by useState<String?>(null)

    val externalRelayRef = useRef<Boolean>(props.externalRelayEnabled)
    useEffect(props.externalRelayEnabled) {
        externalRelayRef.current = props.externalRelayEnabled
    }

    useEffect(props.pendingUri) {
        val incoming = props.pendingUri
        if (!incoming.isNullOrBlank()) {
            uriInput = incoming
            errorText = null
            redirectUriResult = null
            needsExternalRelayPrompt = false
            statusText = "Loaded handoff URI (${incoming.substringBefore("://").ifEmpty { "URI" }}). Ready to present."
            props.onLogEvent("Loaded incoming wallet URI (${incoming.take(48)}...)")
            props.onConsumePendingUri()
        }
    }

    fun startPresentment(forceRelayOverride: Boolean = false) {
        if (running) return
        val normalized = try {
            WebWalletBridge.normalizeIncomingWalletUri(uriInput)
        } catch (e: IllegalArgumentException) {
            errorText = e.message ?: "Invalid wallet URI"
            return
        }

        val kind = WebWalletBridge.classifyWalletUri(normalized)
        if (kind == WalletUriKind.MDOC_READER_QR) {
            props.onLogEvent("Detected mdocreader: URI; forwarding to BLE Reader QR panel.")
            props.onForwardReaderQrUri(normalized)
            return
        }

        if (forceRelayOverride && !props.externalRelayEnabled) {
            externalRelayRef.current = true
            props.onSetExternalRelayEnabled(true)
        }

        running = true
        errorText = null
        redirectUriResult = null
        needsExternalRelayPrompt = false
        statusText = "Fetching authorization request and evaluating matching credentials..."
        props.onLogEvent("Starting $kind presentment via uriSchemePresentment()")

        mainScope.launch {
            try {
                val engineFactory = WalletHttpClientEngineFactory(
                    allowExternalRelay = { externalRelayRef.current == true },
                    onTrace = props.onHttpTrace,
                )
                val redirectUri = uriSchemePresentment(
                    source = props.presentmentSource,
                    uri = normalized,
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = engineFactory,
                    onTelemetry = { telemetry ->
                        props.onLogEvent(
                            "Presentment telemetry: protocol=${telemetry.protocol}, outcome=${telemetry.outcome}"
                        )
                    },
                )
                val validatedRedirect = redirectUri?.let(::validateRedirectHttpsUri)
                redirectUriResult = validatedRedirect
                statusText = if (validatedRedirect != null) {
                    "Presentment succeeded! Verifier returned an https:// redirect URI."
                } else {
                    "Presentment completed successfully and response was delivered to the verifier."
                }
                props.onLogEvent("URI Scheme presentment completed (${if (validatedRedirect != null) "with redirect_uri" else "no redirect_uri"}).")}
            catch (e: WalletExternalRelayDisabledException) {
                statusText = null
                errorText = e.message
                needsExternalRelayPrompt = true
                props.onLogEvent("Blocked cross-origin verifier call (external relay disabled)")
            } catch (e: PresentmentCanceledException) {
                statusText = null
                errorText = "Presentment canceled by user."
                props.onLogEvent("URI Scheme presentment canceled by user")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                statusText = null
                val msg = e.message ?: e::class.simpleName ?: "Presentment failed"
                errorText = msg
                props.onLogEvent("URI Scheme presentment failed: $msg")
            } finally {
                running = false
            }
        }
    }

    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 12.px
            padding = 16.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
        }

        span {
            css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color("#ffffff") }
            +"URI Scheme & QR Presentment (mdoc://, openid4vp://, openidvp://)"
        }

        p {
            css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
            +(
                "Scan or paste a verifier QR/URI from tools.multipaz.org (/verifier or /verifier-openid4vp) " +
                    "or an external verifier. Same-origin verifier requests run directly via browser fetch()."
                )
        }

        WalletQrScannerControl {
            buttonLabel = "Scan URI QR with Camera"
            uploadLabel = "or upload QR image:"
            onDecoded = { decoded ->
                uriInput = decoded
                errorText = null
                needsExternalRelayPrompt = false
                statusText = "Decoded QR payload into URI input."
            }
            onError = { err -> errorText = err }
        }

        textarea {
            rows = 3
            placeholder = "Paste mdoc://..., openid4vp://..., openidvp://..., mdoc-openid4vp://..., haip-vp://..., or eudi-openid4vp://..."
            value = uriInput
            css {
                width = 100.pct
                boxSizing = BoxSizing.borderBox
                padding = 10.px
                borderRadius = 8.px
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                color = Color(VerifierColors.SLATE_100)
                fontFamily = FontFamily.monospace
                fontSize = 12.px
            }
            onChange = { event ->
                uriInput = event.target.unsafeCast<HTMLTextAreaElement>().value
            }
        }

        // Opt-in CORS relay toggle
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 8.px
                padding = 10.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 4.px
            }
            label {
                css {
                    display = Display.flex
                    alignItems = AlignItems.center
                    gap = 8.px
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    color = Color(VerifierColors.SLATE_100)
                    cursor = Cursor.pointer
                }
                input {
                    type = "checkbox".unsafeCast<InputType>()
                    checked = props.externalRelayEnabled
                    onChange = { event ->
                        props.onSetExternalRelayEnabled(event.target.checked)
                        needsExternalRelayPrompt = false
                    }
                }
                +"Use tools.multipaz.org CORS relay for external verifiers (/api/wallet/http-relay)"
            }
            span {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                +(
                    "Off by default. Same-origin tools.multipaz.org verifiers bypass the relay completely. " +
                        "Encrypted OpenID4VP (direct_post.jwt) and Annex A (mdoc://) stay end-to-end encrypted; " +
                        "unencrypted direct_post is readable by the relay in transit."
                    )
            }
        }

        errorText?.let { msg ->
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                    borderRadius = 8.px
                    padding = 10.px
                    fontSize = 12.px
                    color = Color("#fecaca")
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 8.px
                }
                span { +msg }
                if (needsExternalRelayPrompt) {
                    button {
                        css {
                            alignSelf = web.cssom.AlignSelf.flexStart
                            padding = Padding(6.px, 12.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                            background = Color("#451a03")
                            color = Color(VerifierColors.AMBER_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { startPresentment(forceRelayOverride = true) }
                        +"Enable External Relay & Retry"
                    }
                }
            }
        }

        statusText?.let { msg ->
            div {
                css {
                    background = Color("#064e3b")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_600))
                    borderRadius = 8.px
                    padding = 10.px
                    fontSize = 12.px
                    color = Color("#d1fae5")
                }
                +msg
            }
        }

        redirectUriResult?.let { targetUrl ->
            a {
                href = targetUrl
                asDynamic().target = "_blank"
                rel = "noopener noreferrer"
                css {
                    alignSelf = web.cssom.AlignSelf.flexStart
                    padding = Padding(8.px, 14.px)
                    borderRadius = 8.px
                    background = Color(VerifierColors.BLUE_600)
                    color = Color("#ffffff")
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    textDecoration = None.none
                }
                +"Open Verifier Redirect URI →"
            }
        }

        div {
            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
            button {
                disabled = running || uriInput.isBlank()
                css {
                    padding = Padding(9.px, 16.px)
                    borderRadius = 8.px
                    border = None.none
                    background = Color(
                        if (!running && uriInput.isNotBlank()) VerifierColors.EMERALD_600 else VerifierColors.SLATE_700
                    )
                    color = Color("#ffffff")
                    fontSize = 13.px
                    fontWeight = FontWeight.bold
                    cursor = if (!running && uriInput.isNotBlank()) Cursor.pointer else Cursor.notAllowed
                }
                onClick = { startPresentment() }
                +if (running) "Presenting..." else "Start Presentment"
            }
            button {
                disabled = running || uriInput.isEmpty()
                css {
                    padding = Padding(9.px, 12.px)
                    borderRadius = 8.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                    background = Color(VerifierColors.SLATE_900)
                    color = Color(VerifierColors.SLATE_300)
                    fontSize = 12.px
                    cursor = if (running || uriInput.isEmpty()) Cursor.notAllowed else Cursor.pointer
                }
                onClick = {
                    uriInput = ""
                    errorText = null
                    statusText = null
                    redirectUriResult = null
                    needsExternalRelayPrompt = false
                }
                +"Clear"
            }
        }
    }
}

internal fun validateRedirectHttpsUri(rawRedirect: String): String {
    require(rawRedirect.isNotEmpty() && rawRedirect == rawRedirect.trim()) {
        "Invalid redirect_uri: must not contain leading/trailing whitespace"
    }
    require(rawRedirect.none { it.code < 0x20 || it.code == 0x7F || it.isWhitespace() }) {
        "Invalid redirect_uri: contains whitespace or control characters"
    }
    require(rawRedirect.startsWith("https://", ignoreCase = true)) {
        "Invalid redirect_uri: expected an https:// URL"
    }
    val afterScheme = rawRedirect.substring("https://".length)
    val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
    require(authority.isNotEmpty() && '@' !in authority && '\\' !in authority) {
        "Invalid redirect_uri: invalid or empty authority"
    }
    val hostPart = if (authority.startsWith("[")) {
        authority.substringAfter('[').substringBefore(']', "")
    } else {
        authority.substringBefore(':')
    }
    require(hostPart.isNotEmpty()) {
        "Invalid redirect_uri: missing authority host"
    }
    val parsed = Url(rawRedirect)
    require(
        parsed.protocol == URLProtocol.HTTPS &&
            parsed.host.isNotBlank() &&
            parsed.user == null &&
            parsed.password == null,
    ) {
        "Invalid redirect_uri: expected an https:// URL with valid host"
    }
    return rawRedirect
}
