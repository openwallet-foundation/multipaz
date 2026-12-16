@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.await
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.useIsCompactViewport
import org.multipaz.tools.frontend.wallet.WebWalletBridge
import org.multipaz.util.Constants
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.w3c.fetch.Headers
import org.w3c.fetch.RequestInit
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useEffectWithCleanup
import react.useState
import web.cssom.AlignItems
import web.cssom.Background
import web.cssom.Border
import web.cssom.BoxShadow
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
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.Resize
import web.cssom.TextAlign
import web.cssom.TextDecoration
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

external interface AnnexAInvocationModalProps : Props {
    var isOpen: Boolean
    var scheme: String
    var sessionEncryptionCurve: EcCurve
    var config: DeviceRequestConfig
    var allZkSpecs: List<ZkSystemSpec>
    var docTypeRepo: DocumentTypeRepository
    var runtime: VerifierRuntime?
    var trustEntriesCount: Int
    var resolveSigningKey: suspend (keyRef: String) -> Pair<AsymmetricKey.X509Compatible, Boolean>
    var onConsumeBuiltInKeys: suspend () -> Unit
    var onResult: (VerifierResponseResult) -> Unit
    var onCancelled: () -> Unit
    var onClose: () -> Unit
    var onOpenInParser: ((pathWithHash: String) -> Unit)?
}

internal enum class AnnexAPhase(val stepIndex: Int, val label: String) {
    INITIALIZING(0, "Creating encrypted relay session..."),
    WAITING_ENGAGEMENT(1, "Waiting for wallet engagement (scan QR or click link)"),
    SENDING_REQUEST(2, "Sending encrypted DeviceRequest to wallet"),
    WAITING_RESPONSE(3, "Waiting for wallet approval & encrypted DeviceResponse"),
    VERIFYING(4, "Decrypting & verifying DeviceResponse locally"),
    FAILED(-1, "Session failed"),
}

val AnnexAInvocationModal: FC<AnnexAInvocationModalProps> = FC { props ->
    var phase by useState(AnnexAPhase.INITIALIZING)
    var launchUri by useState("")
    var sessionIdState by useState("")
    var expiresAtEpochSeconds by useState(0L)
    var remainingSeconds by useState(0L)
    var errorMessage by useState("")
    var statusNotice by useState("")
    var copiedUri by useState(false)
    var modalTab by useState("qr") // "qr" | "cbor"
    var liveReaderEngagement by useState<DataItem?>(null)
    var liveReaderEngagementHex by useState("")
    var copiedEngHex by useState(false)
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

    useEffectWithCleanup(expiresAtEpochSeconds, props.isOpen) {
        if (props.isOpen && expiresAtEpochSeconds > 0L) {
            var active = true
            val job = mainScope.launch {
                while (active) {
                    val nowSec = Clock.System.now().epochSeconds
                    remainingSeconds = maxOf(0L, expiresAtEpochSeconds - nowSec)
                    delay(1.seconds)
                }
            }
            onCleanup {
                active = false
                job.cancel()
            }
        }
    }

    useEffectWithCleanup(props.isOpen, props.sessionEncryptionCurve) {
        if (props.isOpen) {
            var cancelled = false

            phase = AnnexAPhase.INITIALIZING
            launchUri = ""
            sessionIdState = ""
            expiresAtEpochSeconds = 0L
            remainingSeconds = 0L
            errorMessage = ""
            statusNotice = ""
            copiedUri = false
            modalTab = "qr"
            liveReaderEngagement = null
            liveReaderEngagementHex = ""
            copiedEngHex = false
            showQrOnPhone = false

            val workerJob: Job = mainScope.launch {
                runAnnexARelaySession(
                    scheme = props.scheme,
                    sessionEncryptionCurve = props.sessionEncryptionCurve,
                    config = props.config,
                    allZkSpecs = props.allZkSpecs,
                    docTypeRepo = props.docTypeRepo,
                    runtime = props.runtime,
                    trustEntriesCount = props.trustEntriesCount,
                    origin = window.location.origin,
                    resolveSigningKey = props.resolveSigningKey,
                    onConsumeBuiltInKeys = props.onConsumeBuiltInKeys,
                    isCancelled = { cancelled },
                    onPhaseChange = { nextPhase ->
                        if (!cancelled) {
                            phase = nextPhase
                        }
                    },
                    onSessionCreated = { sid, expSec ->
                        if (!cancelled) {
                            sessionIdState = sid
                            expiresAtEpochSeconds = expSec
                        }
                    },
                    onReaderEngagementReady = { reItem, reHex, uri ->
                        if (!cancelled) {
                            liveReaderEngagement = reItem
                            liveReaderEngagementHex = reHex
                            launchUri = uri
                        }
                    },
                    onStatusNotice = { notice ->
                        if (!cancelled) {
                            statusNotice = notice
                        }
                    },
                    onError = { err ->
                        if (!cancelled) {
                            errorMessage = err
                        }
                    },
                    onResult = { res ->
                        if (!cancelled) {
                            props.onResult(res)
                        }
                    },
                )
            }

            onCleanup {
                cancelled = true
                workerJob.cancel()
            }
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
            backgroundColor = Color("rgba(2, 6, 23, 0.8)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            zIndex = integer(1100)
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 8.px
            }
        }
        onClick = {
            props.onCancelled()
            props.onClose()
        }

        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 16.px
                padding = 24.px
                width = 560.px
                maxWidth = 94.pct
                maxHeightDvh(92)
                overflowY = "auto".unsafeCast<Overflow>()
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.65)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    maxWidth = 96.pct
                    padding = 14.px
                    borderRadius = 12.px
                    gap = 12.px
                }
            }
            onClick = { it.stopPropagation() }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 8.px
                }
                h3 {
                    css { fontSize = 18.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"ISO 18013-7 Annex A Request"
                }
                button {
                    css {
                        flexShrink = number(0.0)
                        minWidth = 32.px
                        minHeight = 32.px
                        background = Color("transparent")
                        border = None.none
                        color = Color(VerifierColors.SLATE_400)
                        fontSize = 18.px
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        props.onCancelled()
                        props.onClose()
                    }
                    +"✕"
                }
            }

            p {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                +"Zero-knowledge HTTP relay — the server only forwards opaque encrypted payloads. "
                +"Session keys and verification stay strictly inside this browser tab."
            }

            if (statusNotice.isNotEmpty() && phase != AnnexAPhase.FAILED) {
                div {
                    css {
                        background = Color("#451a03")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                        borderRadius = 8.px
                        padding = Padding(8.px, 10.px)
                        fontSize = 11.px
                        color = Color(VerifierColors.AMBER_400)
                    }
                    +statusNotice
                }
            }

            if (launchUri.isNotEmpty() && phase != AnnexAPhase.FAILED) {
                div {
                    css {
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 12.px
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 12.px
                        padding = 16.px
                        onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                            padding = 12.px
                        }
                    }

                    // Modal Tabs: QR & Launch URI vs ReaderEngagement CBOR
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        div {
                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                            listOf("qr" to "QR & Launch URI", "cbor" to "ReaderEngagement CBOR").forEach { (tid, labelText) ->
                                val active = modalTab == tid
                                button {
                                    css {
                                        padding = Padding(6.px, 12.px)
                                        borderRadius = 8.px
                                        border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_600))
                                        background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_900)
                                        color = Color("#ffffff")
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    onClick = { modalTab = tid }
                                    +labelText
                                }
                            }
                        }

                        span {
                            css {
                                fontSize = 11.px
                                fontFamily = FontFamily.monospace
                                color = Color(VerifierColors.EMERALD_400)
                                background = Color(VerifierColors.SLATE_900)
                                padding = Padding(4.px, 8.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            }
                            +sessionEncryptionShortLabel(props.sessionEncryptionCurve)
                        }
                    }

                    if (modalTab == "qr") {
                        val schemeValid = validateAnnexAScheme(props.scheme) != null
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; alignItems = AlignItems.center; gap = 12.px }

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
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_400))
                                                    background = Color(VerifierColors.EMERALD_600)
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
                                            rel = "noopener noreferrer"
                                            css {
                                                width = 100.pct
                                                textAlign = TextAlign.center
                                                padding = Padding(12.px, 16.px)
                                                borderRadius = 8.px
                                                background = Color(VerifierColors.BLUE_600)
                                                color = Color("#ffffff")
                                                fontSize = 14.px
                                                fontWeight = FontWeight.bold
                                                textDecoration = None.none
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
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 13.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            window.navigator.clipboard.writeText(launchUri)
                                            copiedUri = true
                                        }
                                        +if (copiedUri) "✓ Copied URI" else "Copy URI"
                                    }
                                    button {
                                        css {
                                            width = 100.pct
                                            padding = Padding(8.px, 12.px)
                                            borderRadius = 8.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            background = Color(VerifierColors.SLATE_950)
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

                            if (!isPhone) {
                                div {
                                    css {
                                        display = Display.flex
                                        gap = 10.px
                                        alignItems = AlignItems.center
                                        flexWrap = FlexWrap.wrap
                                        justifyContent = JustifyContent.center
                                    }
                                    if (schemeValid) {
                                        if (webWalletEnabled) {
                                            button {
                                                css {
                                                    padding = Padding(8.px, 16.px)
                                                    borderRadius = 8.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_400))
                                                    background = Color(VerifierColors.EMERALD_600)
                                                    color = Color("#ffffff")
                                                    fontSize = 13.px
                                                    fontWeight = FontWeight.bold
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = { WebWalletBridge.handoffUriToWebWallet(launchUri) }
                                                +"Open in Multipaz Web Wallet"
                                            }
                                        }
                                        a {
                                            href = launchUri
                                            rel = "noopener noreferrer"
                                            css {
                                                padding = Padding(8.px, 16.px)
                                                borderRadius = 8.px
                                                background = Color(VerifierColors.BLUE_600)
                                                color = Color("#ffffff")
                                                fontSize = 13.px
                                                fontWeight = FontWeight.bold
                                                textDecoration = None.none
                                            }
                                            +"Open in Wallet App"
                                        }
                                    }
                                    button {
                                        css {
                                            padding = Padding(8.px, 14.px)
                                            borderRadius = 8.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            window.navigator.clipboard.writeText(launchUri)
                                            copiedUri = true
                                        }
                                        +if (copiedUri) "✓ Copied URI" else "Copy URI"
                                    }
                                }
                            }

                            div {
                                css {
                                    width = 100.pct
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                    borderRadius = 8.px
                                    padding = 8.px
                                    fontFamily = FontFamily.monospace
                                    fontSize = 10.px
                                    color = Color(VerifierColors.SLATE_400)
                                    wordBreak = WordBreak.breakAll
                                    maxHeight = 64.px
                                    overflowY = "auto".unsafeCast<Overflow>()
                                }
                                +launchUri
                            }
                        }
                    } else {
                        val reItem = liveReaderEngagement
                        if (reItem != null) {
                            CborDiagnosticViewer {
                                diagText = Cdn.encode(reItem, CdnGeneratorOptions.Pretty)
                                maxHeight = 240.px
                            }
                        }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                            span {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                +"Encoded Size: ${liveReaderEngagementHex.length / 2} bytes"
                            }
                            div {
                                css { display = Display.flex; gap = 6.px }
                                props.onOpenInParser?.let { openParser ->
                                    button {
                                        css {
                                            padding = Padding(5.px, 10.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.SKY_400)
                                            fontSize = 11.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        disabled = liveReaderEngagementHex.isEmpty()
                                        onClick = { openParser("/cbor#$liveReaderEngagementHex") }
                                        +"↗ Open in CBOR Decoder"
                                    }
                                }
                                button {
                                    css {
                                        padding = Padding(5.px, 10.px)
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 11.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    disabled = liveReaderEngagementHex.isEmpty()
                                    onClick = {
                                        window.navigator.clipboard.writeText(liveReaderEngagementHex)
                                        copiedEngHex = true
                                    }
                                    +if (copiedEngHex) "✓ Copied Hex" else "Copy CBOR Hex"
                                }
                            }
                        }
                        textarea {
                            readOnly = true
                            value = liveReaderEngagementHex
                            rows = 3
                            css {
                                width = 100.pct
                                background = Color(VerifierColors.SLATE_950)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                borderRadius = 8.px
                                padding = 8.px
                                fontFamily = FontFamily.monospace
                                fontSize = 10.px
                                color = Color(VerifierColors.EMERALD_400)
                                resize = Resize.vertical
                            }
                        }
                    }
                }
            }

            // 4-step live status tracker
            div {
                css {
                    background = Color(VerifierColors.SLATE_800)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 10.px
                    padding = 12.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 8.px
                }
                val steps = listOf(
                    1 to "1. Waiting for wallet engagement",
                    2 to "2. Sending encrypted DeviceRequest",
                    3 to "3. Waiting for wallet DeviceResponse",
                    4 to "4. Decrypting & verifying locally",
                )
                steps.forEach { (idx, text) ->
                    val currentStep = phase.stepIndex
                    val done = currentStep > idx
                    val active = currentStep == idx
                    div {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            gap = 8.px
                            fontSize = 12.px
                            color = Color(
                                when {
                                    done -> VerifierColors.EMERALD_400
                                    active -> VerifierColors.SKY_400
                                    else -> VerifierColors.SLATE_400
                                }
                            )
                            fontWeight = if (active || done) FontWeight.bold else FontWeight.normal
                        }
                        span { +if (done) "✓" else if (active) "●" else "○" }
                        span { +text }
                    }
                }
                if (sessionIdState.isNotEmpty() && expiresAtEpochSeconds > 0L) {
                    div {
                        css {
                            marginTop = 4.px
                            fontSize = 11.px
                            color = Color(VerifierColors.SLATE_400)
                        }
                        +"Session ${sessionIdState.take(8)}… • expires in ${remainingSeconds}s"
                    }
                }
            }

            if (errorMessage.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = 12.px
                        color = Color("#fecaca")
                        fontSize = 12.px
                        textAlign = TextAlign.left
                    }
                    +"Annex A Relay Error: $errorMessage"
                }
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                button {
                    css {
                        padding = Padding(8.px, 16.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_100)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        props.onCancelled()
                        props.onClose()
                    }
                    +if (phase == AnnexAPhase.FAILED) "Close" else "Cancel Request"
                }
            }
        }
    }
}

/**
 * Executes an ISO/IEC 18013-7 Annex A zero-knowledge HTTP relay session, retrying transient `GET`
 * poll interruptions (such as mobile browser tab suspension) without retrying non-idempotent `POST`
 * calls.
 */
internal suspend fun runAnnexARelaySession(
    scheme: String,
    sessionEncryptionCurve: EcCurve,
    config: DeviceRequestConfig,
    allZkSpecs: List<ZkSystemSpec>,
    docTypeRepo: DocumentTypeRepository,
    runtime: VerifierRuntime?,
    trustEntriesCount: Int,
    origin: String,
    resolveSigningKey: suspend (keyRef: String) -> Pair<AsymmetricKey.X509Compatible, Boolean>,
    onConsumeBuiltInKeys: suspend () -> Unit,
    isCancelled: () -> Boolean,
    onPhaseChange: (AnnexAPhase) -> Unit,
    onSessionCreated: (sessionId: String, expiresAtEpochSeconds: Long) -> Unit,
    onReaderEngagementReady: (reItem: DataItem, reHex: String, launchUri: String) -> Unit,
    onStatusNotice: (String) -> Unit,
    onError: (String) -> Unit,
    onResult: (VerifierResponseResult) -> Unit,
    retryDelay: suspend (Duration) -> Unit = ::waitForRetryOrVisibility,
) {
    var activeSessionId: String? = null
    var activeBrowserToken: String? = null
    var completed = false
    var eReaderKeyRef: EcPrivateKey? = null
    var sessionEncryption: SessionEncryption? = null
    var docEncryptionKeys: Map<Int, EcPrivateKey> = emptyMap()

    try {
        val cleanScheme = validateAnnexAScheme(scheme)
            ?: throw IllegalArgumentException(
                "Unsupported Annex A URI scheme '$scheme'. Only custom mdoc schemes are allowed."
            )

        val eReaderKey = Crypto.createEcPrivateKey(sessionEncryptionCurve)
        eReaderKeyRef = eReaderKey

        val createInit = js("({})").unsafeCast<RequestInit>()
        createInit.method = "POST"
        val createResp = window.fetch("/api/annex-a/sessions", createInit).await()
        val createText = createResp.text().await()
        if (!createResp.ok) {
            val msg = try {
                Json.parseToJsonElement(createText).jsonObject["error"]?.jsonPrimitive?.content
            } catch (_: Throwable) {
                null
            }
            throw IllegalStateException(msg ?: "Failed to create Annex A relay session (HTTP ${createResp.status})")
        }
        val sessionObj = Json.parseToJsonElement(createText).jsonObject
        val sessionId = sessionObj["sessionId"]?.jsonPrimitive?.content
            ?: throw IllegalStateException("Server did not return sessionId")
        val browserToken = sessionObj["browserToken"]?.jsonPrimitive?.content
            ?: throw IllegalStateException("Server did not return browserToken")
        val expSec = sessionObj["expiresAtEpochSeconds"]?.jsonPrimitive?.longOrNull ?: 0L
        val expiresAtEpochMs = expSec.takeIf { it > 0L }?.let { it * 1000L }
        activeSessionId = sessionId
        activeBrowserToken = browserToken
        if (isCancelled()) return

        onSessionCreated(sessionId, expSec)

        val walletRelayUrl = "$origin/api/annex-a/s/$sessionId"
        val readerEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
            addConnectionMethod(MdocConnectionMethod.Http(uri = walletRelayUrl))
        }
        val reItem = readerEngagement.toDataItem()
        val encodedReaderEngagement = Cbor.encode(reItem)
        val computedUri = "$cleanScheme://${encodedReaderEngagement.toBase64Url()}"
        onReaderEngagementReady(reItem, encodedReaderEngagement.toHex(), computedUri)
        onPhaseChange(AnnexAPhase.WAITING_ENGAGEMENT)

        var activeTranscript: DataItem? = null
        var builtDeviceRequest: DeviceRequest? = null
        var rawRequestHex = ""
        var rawTranscriptHex = ""
        var waitingAfterPause = false

        while (!isCancelled()) {
            val pollHeaders = Headers().apply {
                append("Authorization", "Bearer $browserToken")
            }
            val pollResult = fetchRelayPollWithRetry(
                url = "/api/annex-a/sessions/$sessionId/poll",
                headers = pollHeaders,
                expiresAtEpochMs = expiresAtEpochMs,
                isCancelled = isCancelled,
                retryDelay = retryDelay,
                onRetryNotice = {
                    waitingAfterPause = true
                    if (!isCancelled()) {
                        onStatusNotice("Connection paused while switching apps; reconnecting...")
                    }
                },
            ) ?: break
            if (isCancelled()) break

            if (waitingAfterPause) {
                waitingAfterPause = false
                onStatusNotice("")
            }

            if (pollResult.statusCode == 204) {
                delay(150.milliseconds)
                continue
            }
            if (!pollResult.ok) {
                val err = try {
                    Json.parseToJsonElement(pollResult.body).jsonObject["error"]?.jsonPrimitive?.content
                } catch (_: Throwable) {
                    null
                }
                throw IllegalStateException(err ?: "Relay poll error (HTTP ${pollResult.statusCode})")
            }

            val pollJson = Json.parseToJsonElement(pollResult.body).jsonObject
            val stepNum = pollJson["step"]?.jsonPrimitive?.intOrNull ?: 0
            val payloadB64 = pollJson["payloadBase64Url"]?.jsonPrimitive?.content ?: ""

            if (stepNum == 1) {
                if (sessionEncryption != null) {
                    throw IllegalStateException("Duplicate step 1 message")
                }
                onPhaseChange(AnnexAPhase.SENDING_REQUEST)
                val rawWalletStep1 = payloadB64.fromBase64Url()
                val devEngagementBytes = ByteString(SessionEncryption.getDeviceEngagementBytes(rawWalletStep1.toByteArray()))
                val decodedDevEng = DeviceEngagement.fromDataItem(Cbor.decode(devEngagementBytes))
                check(decodedDevEng.eDeviceKey.curve == eReaderKey.curve) {
                    "Holder EDeviceKey curve ${decodedDevEng.eDeviceKey.curve} does not match " +
                        "EReaderKey curve ${eReaderKey.curve}"
                }

                val transcript = buildCborArray {
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(devEngagementBytes)))
                    add(Cbor.decode(readerEngagement.eReaderKeyBytes!!))
                    add(ReaderEngagement.computeHandover(encodedReaderEngagement.toByteArray()))
                }
                val encodedTranscript = Cbor.encode(transcript)
                val se = SessionEncryption(
                    role = MdocRole.MDOC_READER,
                    eSelfKey = eReaderKey,
                    remotePublicKey = decodedDevEng.eDeviceKey,
                    encodedSessionTranscript = encodedTranscript.toByteArray(),
                ).apply {
                    setSendSessionEstablishment(false)
                }
                sessionEncryption = se

                val built = buildSignedDeviceRequest(
                    config = config,
                    sessionTranscript = transcript,
                    allZkSpecs = allZkSpecs,
                    resolveSigningKey = resolveSigningKey,
                )
                docEncryptionKeys = built.docEncryptionPrivateKeys
                val devReqBytes = Cbor.encode(built.deviceRequest.toDataItem())
                val encryptedReq = se.encryptMessage(messagePlaintext = devReqBytes.toByteArray(), statusCode = null)

                val replyBody = Json.encodeToString(
                    JsonObject.serializer(),
                    buildJsonObject {
                        put("step", 1)
                        put("payloadBase64Url", ByteString(encryptedReq).toBase64Url())
                    },
                )
                val replyHeaders = Headers().apply {
                    append("Authorization", "Bearer $browserToken")
                    append("Content-Type", "application/json")
                }
                val replyInit = js("({})").unsafeCast<RequestInit>()
                replyInit.method = "POST"
                replyInit.headers = replyHeaders
                replyInit.body = replyBody

                val replyResp = window.fetch("/api/annex-a/sessions/$sessionId/reply", replyInit).await()
                if (!replyResp.ok) {
                    throw IllegalStateException("Failed to deliver encrypted DeviceRequest (HTTP ${replyResp.status})")
                }

                onConsumeBuiltInKeys()

                activeTranscript = transcript
                builtDeviceRequest = built.deviceRequest
                rawRequestHex = devReqBytes.toHex()
                rawTranscriptHex = encodedTranscript.toHex()
                onPhaseChange(AnnexAPhase.WAITING_RESPONSE)
            } else if (stepNum == 2) {
                onPhaseChange(AnnexAPhase.VERIFYING)
                val se = sessionEncryption
                    ?: throw IllegalStateException("Received step 2 response before step 1 engagement completed")
                val transcript = activeTranscript
                    ?: throw IllegalStateException("Missing SessionTranscript")

                val (decryptedRespBytes, sessionStatus) = se.decryptMessage(payloadB64.fromBase64Url().toByteArray())

                // Best-effort session termination reply so the wallet HTTP POST completes cleanly.
                try {
                    val termMsg = se.encryptMessage(
                        messagePlaintext = null,
                        statusCode = Constants.SESSION_DATA_STATUS_SESSION_TERMINATION,
                    )
                    val termHeaders = Headers().apply {
                        append("Authorization", "Bearer $browserToken")
                        append("Content-Type", "application/json")
                    }
                    val termInit = js("({})").unsafeCast<RequestInit>()
                    termInit.method = "POST"
                    termInit.headers = termHeaders
                    termInit.body = Json.encodeToString(
                        JsonObject.serializer(),
                        buildJsonObject {
                            put("step", 2)
                            put("payloadBase64Url", ByteString(termMsg).toBase64Url())
                        },
                    )
                    window.fetch("/api/annex-a/sessions/$sessionId/reply", termInit).await()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                }

                if (decryptedRespBytes == null) {
                    if (isCancelled()) break
                    completed = true
                    onResult(
                        VerifierResponseResult(
                            transport = VerifierTransport.ANNEX_A,
                            timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                            title = config.title,
                            deviceResponse = null,
                            deviceRequest = builtDeviceRequest,
                            sessionTranscript = transcript,
                            docEncryptionKeys = emptyMap(),
                            verificationError = "",
                            verificationStatus = "failed",
                            zkpUnverified = false,
                            decryptedEncryptedBlocks = emptyList(),
                            transportError = "Wallet closed session without returning DeviceResponse (status=$sessionStatus)",
                            rawRequestHex = rawRequestHex,
                            rawResponseHex = "",
                            rawSessionTranscriptHex = rawTranscriptHex,
                            rawEncryptionInfoHex = "",
                            rawW3cJson = "",
                            readerEngagementUri = computedUri,
                        )
                    )
                    break
                }

                val decodedDevResp = DeviceResponse.fromDataItem(Cbor.decode(ByteString(decryptedRespBytes)))
                val evaluated = evaluateDeviceResponseVerification(
                    devResp = decodedDevResp,
                    sessionTranscript = transcript,
                    eReaderKey = AsymmetricKey.anonymous(
                        eReaderKey,
                        eReaderKey.curve.defaultKeyAgreementAlgorithm,
                    ),
                    deviceRequest = builtDeviceRequest,
                    documentTypeRepository = docTypeRepo,
                    docEncryptionPrivateKeys = docEncryptionKeys,
                    trustManager = runtime?.trustManager,
                    trustEntriesCount = trustEntriesCount,
                )

                if (isCancelled()) break
                completed = true
                onResult(
                    VerifierResponseResult(
                        transport = VerifierTransport.ANNEX_A,
                        timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                        title = config.title,
                        deviceResponse = decodedDevResp,
                        deviceRequest = builtDeviceRequest,
                        sessionTranscript = transcript,
                        docEncryptionKeys = emptyMap(),
                        verificationError = evaluated.verificationError,
                        verificationStatus = evaluated.verificationStatus,
                        zkpUnverified = evaluated.zkpUnverified,
                        decryptedEncryptedBlocks = evaluated.decryptedBlocks,
                        coreVerifyError = evaluated.coreVerifyError,
                        hasZkVerifyFailure = evaluated.hasZkVerifyFailure,
                        transportError = "",
                        rawRequestHex = rawRequestHex,
                        rawResponseHex = ByteString(decryptedRespBytes).toHex(),
                        rawSessionTranscriptHex = rawTranscriptHex,
                        rawEncryptionInfoHex = "",
                        rawW3cJson = "",
                        readerEngagementUri = computedUri,
                    )
                )
                break
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        if (!isCancelled()) {
            onError(e.message ?: e.toString())
            onPhaseChange(AnnexAPhase.FAILED)
        }
    } finally {
        withContext(NonCancellable) {
            val sid = activeSessionId
            val tok = activeBrowserToken
            if (!completed && sid != null && tok != null) {
                deleteSessionBestEffort(sid, tok)
            }
            docEncryptionKeys.values.forEach { key ->
                try {
                    key.close()
                } catch (_: Throwable) {
                }
            }
            try {
                if (sessionEncryption != null) {
                    sessionEncryption.close()
                } else {
                    eReaderKeyRef?.close()
                }
            } catch (_: Throwable) {
            }
        }
    }
}

private suspend fun deleteSessionBestEffort(sessionId: String, browserToken: String) {
    try {
        val headers = Headers().apply {
            append("Authorization", "Bearer $browserToken")
        }
        val init = js("({})").unsafeCast<RequestInit>()
        init.method = "DELETE"
        init.headers = headers
        window.fetch("/api/annex-a/sessions/$sessionId", init).await()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
    }
}
