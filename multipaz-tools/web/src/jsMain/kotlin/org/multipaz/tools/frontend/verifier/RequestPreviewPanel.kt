@file:OptIn(
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.transport.isWebBluetoothAvailable
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.onMaxWidth
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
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
import web.cssom.Margin
import web.cssom.None
import web.cssom.OverflowWrap
import web.cssom.Padding
import web.cssom.Position
import web.cssom.Resize
import web.cssom.em
import web.cssom.number
import web.cssom.pct
import web.cssom.px

external interface RequestPreviewPanelProps : Props {
    var config: DeviceRequestConfig
    var transport: VerifierTransport
    var origin: String
    var nonceHex: String
    var hpkePrivateKey: EcPrivateKey?
    var annexAScheme: String
    var bleMaxWriteSize: Int
    var sessionEncryptionCurve: EcCurve
    var previewDeviceRequest: DataItem?
    var previewW3cJson: String
    var previewDevReqHex: String
    var previewReaderEngagement: DataItem?
    var previewReaderEngagementHex: String
    var previewVersion: String
    var previewSignatures: List<String>
    var previewPlaceholderUsed: Boolean
    var buildError: String
    var isInvoking: Boolean
    var invokeError: String
    var onChangeTransport: (VerifierTransport) -> Unit
    var onChangeOrigin: (String) -> Unit
    var onChangeNonceHex: (String) -> Unit
    var onRegenerateNonce: () -> Unit
    var onRegenerateHpkeKey: () -> Unit
    var onChangeAnnexAScheme: (String) -> Unit
    var onChangeBleMaxWriteSize: (Int) -> Unit
    var onChangeSessionEncryptionCurve: (EcCurve) -> Unit
    var onInvokeAnnexC: () -> Unit
    var onInvokeAnnexA: () -> Unit
    var onInvokeProximityBle: () -> Unit
    var onInvokeProximityBleDeviceQr: () -> Unit
    var onManualDecryptAnnexC: (JsonObject) -> Unit
    var onShareTemplate: () -> Unit
    var onOpenTrustedIssuers: (() -> Unit)?
    var onOpenInParser: (pathWithHash: String) -> Unit
}

val RequestPreviewPanel: FC<RequestPreviewPanelProps> = FC { props ->
    var previewTab by useState("summary") // "summary", "cdn", "json", "hex"
    var showManualDecrypt by useState(false)
    var manualRespText by useState("")
    var manualParseError by useState("")
    var copyFeedback by useState("")

    val navCreds = window.navigator.asDynamic().credentials
    val dcApiAvailable = navCreds != null && navCreds.get != null
    val webBluetoothAvailable = isWebBluetoothAvailable()
    val webcamAvailable = isWebcamAvailable()

    fun copyWithFeedback(label: String, text: String) {
        window.navigator.asDynamic().clipboard.writeText(text)
        copyFeedback = "Copied $label"
        window.setTimeout({ copyFeedback = "" }, 2000)
    }

    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 14.px
            padding = 18.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 14.px
            position = Position.sticky
            top = 20.px
            onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                position = Position.static
                padding = 14.px
            }
        }

        // Header + Transport Switcher
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
            h3 { css { margin = 0.px; fontSize = 16.px; color = Color(VerifierColors.SLATE_100) }; +"Transport & Live Request Preview" }
            if (copyFeedback.isNotEmpty()) {
                span { css { fontSize = 11.px; color = Color(VerifierColors.EMERALD_400); fontWeight = FontWeight.bold }; +copyFeedback }
            }
        }

        div {
            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; background = Color(VerifierColors.SLATE_800); padding = 4.px; borderRadius = 8.px }
            for (t in VerifierTransport.entries) {
                val active = props.transport == t
                button {
                    css {
                        flexGrow = number(1.0)
                        padding = Padding(8.px, 10.px)
                        borderRadius = 6.px
                        border = None.none
                        background = Color(if (active) VerifierColors.BLUE_600 else "transparent")
                        color = Color(if (active) "#ffffff" else VerifierColors.SLATE_300)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onChangeTransport(t) }
                    +t.label
                }
            }
        }

        // Transport-Specific Options
        when (props.transport) {
            VerifierTransport.ANNEX_C -> {
                div {
                    css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 12.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }; +"W3C Digital Credentials API" }
                        span {
                            css {
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                padding = Padding(2.px, 8.px)
                                borderRadius = 10.px
                                background = Color(if (dcApiAvailable) "#064e3b" else "#78350f")
                                color = Color(if (dcApiAvailable) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                            }
                            +if (dcApiAvailable) "navigator.credentials.get ✓" else "DC API unavailable in browser"
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); width = 54.px; flexShrink = number(0.0) }; +"Origin:" }
                        input {
                            css {
                                flexGrow = number(1.0)
                                minWidth = 0.px
                                maxWidth = 100.pct
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 12.px
                                padding = Padding(4.px, 8.px)
                            }
                            value = props.origin
                            onChange = { ev -> props.onChangeOrigin(ev.target.value) }
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); width = 54.px; flexShrink = number(0.0) }; +"Nonce:" }
                        input {
                            css {
                                flexGrow = number(1.0)
                                minWidth = 0.px
                                maxWidth = 100.pct
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                                padding = Padding(4.px, 8.px)
                            }
                            value = props.nonceHex
                            onChange = { ev -> props.onChangeNonceHex(ev.target.value) }
                        }
                        button {
                            css { padding = Padding(4.px, 8.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_100); fontSize = 11.px; cursor = Cursor.pointer }
                            onClick = { props.onRegenerateNonce() }
                            +"🎲"
                        }
                    }
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px; fontSize = 11.px }
                        span { css { color = Color(VerifierColors.EMERALD_400) }; +"P-256 HPKE Receiver Key: ${if (props.hpkePrivateKey != null) "Ready" else "Generating..."}" }
                        button {
                            css { padding = Padding(3.px, 8.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_300); fontSize = 11.px; cursor = Cursor.pointer }
                            onClick = { props.onRegenerateHpkeKey() }
                            +"🔄 Rotate HPKE"
                        }
                    }
                }
            }

            VerifierTransport.ANNEX_A -> {
                div {
                    css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 12.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    div {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                        +"ISO 18013-7 Annex A (URI Scheme & HTTP Relay)"
                    }
                    div {
                        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); width = 110.px; flexShrink = number(0.0) }; +"URI Scheme:" }
                        input {
                            css {
                                flexGrow = number(1.0)
                                minWidth = 0.px
                                maxWidth = 100.pct
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 12.px
                                padding = Padding(5.px, 8.px)
                            }
                            value = props.annexAScheme
                            onChange = { ev -> props.onChangeAnnexAScheme(ev.target.value) }
                        }
                        if (props.annexAScheme != "mdoc") {
                            button {
                                css { padding = Padding(4.px, 8.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_300); fontSize = 11.px; cursor = Cursor.pointer }
                                onClick = { props.onChangeAnnexAScheme("mdoc") }
                                +"Reset (`mdoc`)"
                            }
                        }
                    }
                    sessionEncryptionSelector(props.sessionEncryptionCurve, props.onChangeSessionEncryptionCurve)
                    p {
                        css { margin = 0.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_400); lineHeight = 1.4.em }
                        +"Preview below uses a sample SessionTranscript. When invoked, the live SessionTranscript is computed from the wallet's DeviceEngagement via a zero-knowledge HTTP relay."
                    }
                }
            }

            VerifierTransport.PROXIMITY_BLE_READER_QR -> {
                div {
                    css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 12.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }; +"ISO 18013-5 Proximity BLE (Reader QR)" }
                        span {
                            css {
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                padding = Padding(2.px, 8.px)
                                borderRadius = 10.px
                                background = Color(if (webBluetoothAvailable) "#064e3b" else "#78350f")
                                color = Color(if (webBluetoothAvailable) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                            }
                            +if (webBluetoothAvailable) "navigator.bluetooth ✓" else "Web Bluetooth unavailable"
                        }
                    }
                    sessionEncryptionSelector(props.sessionEncryptionCurve, props.onChangeSessionEncryptionCurve)
                    bleWriteChunkSelector(props.bleMaxWriteSize, props.onChangeBleMaxWriteSize)
                    p {
                        css { margin = 0.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_400); lineHeight = 1.4.em }
                        if (webBluetoothAvailable) {
                            +"Generates an ISO/IEC 18013-5 Second Edition Reader QR (GattPeripheral mode) and connects over Web Bluetooth GATT Client (Chromium + HTTPS or localhost)."
                        } else {
                            +"Web Bluetooth (navigator.bluetooth) is unavailable in this browser or context. Open tools.multipaz.org in Chrome/Edge over HTTPS or localhost."
                        }
                    }
                }
            }

            VerifierTransport.PROXIMITY_BLE_DEVICE_QR -> {
                div {
                    css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 12.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }; +"ISO 18013-5 Proximity BLE (Device QR)" }
                        div {
                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                            span {
                                css {
                                    fontSize = 11.px
                                    fontWeight = FontWeight.bold
                                    padding = Padding(2.px, 8.px)
                                    borderRadius = 10.px
                                    background = Color(if (webBluetoothAvailable) "#064e3b" else "#78350f")
                                    color = Color(if (webBluetoothAvailable) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                                }
                                +if (webBluetoothAvailable) "navigator.bluetooth ✓" else "Web Bluetooth unavailable"
                            }
                            span {
                                css {
                                    fontSize = 11.px
                                    fontWeight = FontWeight.bold
                                    padding = Padding(2.px, 8.px)
                                    borderRadius = 10.px
                                    background = Color(if (webcamAvailable) "#064e3b" else "#334155")
                                    color = Color(if (webcamAvailable) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300)
                                }
                                +if (webcamAvailable) "Webcam ✓" else "Webcam unavailable (Image/Paste)"
                            }
                        }
                    }
                    val supportedCurveNames = getSessionEncryptionAlgorithmOptions()
                        .filter { it.browserSupported }
                        .joinToString(", ") { it.curve.jwkName }
                    div {
                        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; fontSize = 11.px }
                        span { css { color = Color(VerifierColors.SLATE_400); width = 110.px; flexShrink = number(0.0) }; +"Session Encryption:" }
                        span {
                            css { color = Color(VerifierColors.EMERALD_400); fontFamily = FontFamily.monospace }
                            +"Auto — matches wallet eDeviceKey ($supportedCurveNames)"
                        }
                    }
                    bleWriteChunkSelector(props.bleMaxWriteSize, props.onChangeBleMaxWriteSize)
                    p {
                        css { margin = 0.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_400); lineHeight = 1.4.em }
                        if (webBluetoothAvailable) {
                            +"Scans the wallet's ISO/IEC 18013-5 Device QR (webcam, image upload, or mdoc: paste) and connects over Web Bluetooth GATT Client (GattPeripheral mode)."
                        } else {
                            +"Web Bluetooth (navigator.bluetooth) is unavailable in this browser or context. Open tools.multipaz.org in Chrome/Edge over HTTPS or localhost."
                        }
                    }
                }
            }
        }

        // Error or Placeholder Warning
        if (props.buildError.isNotEmpty()) {
            div {
                css { background = Color("#450a0a"); border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400)); borderRadius = 8.px; padding = 10.px; color = Color("#fca5a5"); fontSize = 12.px; fontWeight = FontWeight.bold }
                +props.buildError
            }
        } else if (props.previewPlaceholderUsed) {
            div {
                css { background = Color("#451a03"); border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500)); borderRadius = 8.px; padding = 8.px; color = Color(VerifierColors.AMBER_400); fontSize = 11.px }
                +"ℹ️ Preview uses a placeholder signature while built-in key certification is unavailable offline; real certified keys will be fetched on Invoke."
            }
        }
        if (props.buildError.isEmpty() && hasMissingV11UseCases(props.config)) {
            div {
                css {
                    background = Color("#451a03")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                    borderRadius = 8.px
                    padding = 8.px
                    color = Color(VerifierColors.AMBER_400)
                    fontSize = 11.px
                }
                +(
                    "⚠️ ISO 18013-5 v1.1 requires UseCases in DeviceRequestInfo. Enable Explicit " +
                        "DeviceRequestInfo in the editor (a default mandatory UseCase is currently " +
                        "synthesized automatically)."
                    )
            }
        }

        if (props.invokeError.isNotEmpty()) {
            div {
                css { background = Color("#450a0a"); border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400)); borderRadius = 8.px; padding = 10.px; color = Color("#fca5a5"); fontSize = 12.px; fontWeight = FontWeight.bold }
                +props.invokeError
            }
        }

        // Action CTAs (above live wire inspection tabs for immediate access on mobile)
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px; marginTop = 4.px }
            when (props.transport) {
                VerifierTransport.ANNEX_C -> {
                    button {
                        css {
                            width = 100.pct
                            padding = Padding(12.px, 16.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color("linear-gradient(to right, #2563eb, #7c3aed)")
                            color = Color("#ffffff")
                            fontSize = 15.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            boxShadow = BoxShadow(0.px, 4.px, 14.px, Color("rgba(37, 99, 235, 0.35)"))
                            disabled {
                                background = Color(VerifierColors.SLATE_700)
                                cursor = Cursor.notAllowed
                            }
                        }
                        disabled = props.buildError.isNotEmpty() || props.isInvoking || props.previewW3cJson.isBlank()
                        onClick = { props.onInvokeAnnexC() }
                        +if (props.isInvoking) "⏳ Requesting via DC API..." else "🚀 Request Credentials (Annex C)"
                    }
                }
                VerifierTransport.ANNEX_A -> {
                    button {
                        css {
                            width = 100.pct
                            padding = Padding(12.px, 16.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color("linear-gradient(to right, #2563eb, #0284c7)")
                            color = Color("#ffffff")
                            fontSize = 15.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            boxShadow = BoxShadow(0.px, 4.px, 14.px, Color("rgba(2, 132, 199, 0.35)"))
                            disabled {
                                background = Color(VerifierColors.SLATE_700)
                                cursor = Cursor.notAllowed
                            }
                        }
                        disabled = props.buildError.isNotEmpty() || props.isInvoking || props.previewDevReqHex.isEmpty()
                        onClick = { props.onInvokeAnnexA() }
                        +"📱 Generate Annex A QR & Launch URI"
                    }
                }
                VerifierTransport.PROXIMITY_BLE_READER_QR -> {
                    button {
                        css {
                            width = 100.pct
                            padding = Padding(12.px, 16.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color("linear-gradient(to right, #059669, #0284c7)")
                            color = Color("#ffffff")
                            fontSize = 15.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            boxShadow = BoxShadow(0.px, 4.px, 14.px, Color("rgba(5, 150, 105, 0.35)"))
                            disabled {
                                background = Color(VerifierColors.SLATE_700)
                                cursor = Cursor.notAllowed
                            }
                        }
                        disabled = props.buildError.isNotEmpty() || props.isInvoking || !webBluetoothAvailable || props.previewDevReqHex.isEmpty()
                        onClick = { props.onInvokeProximityBle() }
                        +if (webBluetoothAvailable) {
                            "📡 Show Reader QR & Connect via BLE"
                        } else {
                            "Web Bluetooth Unavailable in Browser"
                        }
                    }
                }
                VerifierTransport.PROXIMITY_BLE_DEVICE_QR -> {
                    button {
                        css {
                            width = 100.pct
                            padding = Padding(12.px, 16.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color("linear-gradient(to right, #0284c7, #059669)")
                            color = Color("#ffffff")
                            fontSize = 15.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            boxShadow = BoxShadow(0.px, 4.px, 14.px, Color("rgba(2, 132, 199, 0.35)"))
                            disabled {
                                background = Color(VerifierColors.SLATE_700)
                                cursor = Cursor.notAllowed
                            }
                        }
                        disabled = props.buildError.isNotEmpty() || props.isInvoking || !webBluetoothAvailable || props.previewDevReqHex.isEmpty()
                        onClick = { props.onInvokeProximityBleDeviceQr() }
                        +if (webBluetoothAvailable) {
                            "📷 Scan Device QR & Connect via BLE"
                        } else {
                            "Web Bluetooth Unavailable in Browser"
                        }
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                button {
                    css {
                        flexGrow = number(1.0)
                        minWidth = 140.px
                        padding = Padding(8.px, 12.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_300)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                        hover { background = Color(VerifierColors.SLATE_700) }
                    }
                    onClick = { props.onShareTemplate() }
                    +"🔗 Share Request Template"
                }
                props.onOpenTrustedIssuers?.let { openTrusted ->
                    button {
                        css {
                            flexGrow = number(1.0)
                            minWidth = 120.px
                            padding = Padding(8.px, 12.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            hover { background = Color(VerifierColors.SLATE_700) }
                        }
                        onClick = { openTrusted() }
                        +"🛡 Trusted Issuers"
                    }
                }
            }
        }

        // Live Preview Inspection Sub-tabs
        val effectivePreviewTab = if (
            props.transport == VerifierTransport.PROXIMITY_BLE_DEVICE_QR && previewTab == "json"
        ) {
            "summary"
        } else {
            previewTab
        }
        div {
            css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); paddingBottom = 8.px }
            val tabs = buildList {
                add("summary" to "Summary")
                add("cdn" to "DeviceRequest (CDN)")
                when (props.transport) {
                    VerifierTransport.ANNEX_C -> add("json" to "W3C JSON")
                    VerifierTransport.ANNEX_A,
                    VerifierTransport.PROXIMITY_BLE_READER_QR -> add("json" to "ReaderEngagement CBOR")
                    VerifierTransport.PROXIMITY_BLE_DEVICE_QR -> Unit
                }
                add("hex" to "CBOR Hex")
            }
            for ((tid, tLabel) in tabs) {
                val active = effectivePreviewTab == tid
                button {
                    css {
                        padding = Padding(5.px, 10.px)
                        borderRadius = 6.px
                        border = None.none
                        background = Color(if (active) VerifierColors.SLATE_700 else "transparent")
                        color = Color(if (active) VerifierColors.SKY_400 else VerifierColors.SLATE_400)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { previewTab = tid }
                    +tLabel
                }
            }
        }

        when (effectivePreviewTab) {
            "summary" -> {
                val previewDevReq = props.previewDeviceRequest?.let { previewItem ->
                    try {
                        DeviceRequest.fromDataItem(previewItem)
                    } catch (_: Throwable) {
                        null
                    }
                }
                val docCount = previewDevReq?.docRequests?.size ?: props.config.docRequests.size
                val encryptedCount = previewDevReq?.docRequests?.count {
                    it.docRequestInfo?.docResponseEncryption != null
                } ?: props.config.docRequests.count { it.encryption.enabled }
                val encryptionCurves = previewDevReq?.docRequests
                    ?.mapNotNull { it.docRequestInfo?.docResponseEncryption?.recipientPublicKey?.curve?.name }
                    ?.distinct()
                    ?.takeIf { it.isNotEmpty() }
                    ?: props.config.docRequests
                        .filter { it.encryption.enabled }
                        .map { dr ->
                            if (dr.encryption.mode == "custom") {
                                "Custom"
                            } else {
                                encryptionCurveFromName(dr.encryption.ephemeralCurve).name
                            }
                        }
                        .distinct()
                val encryptionSummary = if (encryptedCount > 0) {
                    val label = encryptionCurves.joinToString(", ").ifEmpty { "HPKE" }
                    "$encryptedCount DocRequest(s) ($label HPKE)"
                } else {
                    "Off"
                }
                div {
                    css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 12.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px; fontSize = 12.px }
                    if (props.config.rawDeviceRequestCdnOverride != null) {
                        summaryRow("Builder Mode", "Raw DeviceRequest CDN Override")
                    }
                    summaryRow(
                        "DeviceRequest Version",
                        props.previewVersion.ifEmpty { if (props.config.versionMode == "1.0") "1.0" else "1.1" },
                    )
                    summaryRow("DocRequests", "$docCount")
                    summaryRow(
                        "Reader Auth Signatures",
                        if (props.previewSignatures.isEmpty()) "Unsigned" else props.previewSignatures.joinToString(", ")
                    )
                    summaryRow(
                        "Encrypted Documents",
                        encryptionSummary
                    )
                    summaryRow(
                        "Purpose Hints",
                        formatPurposeHintsSummaryText(props.config),
                    )
                    summaryRow(
                        "Encoded Size",
                        if (props.previewDevReqHex.isNotEmpty()) "${props.previewDevReqHex.length / 2} bytes" else "—"
                    )
                }
            }

            "cdn" -> {
                val di = props.previewDeviceRequest
                if (di != null) {
                    CborDiagnosticViewer {
                        diagText = Cdn.encode(di, CdnGeneratorOptions.Pretty)
                        maxHeight = 280.px
                    }
                } else {
                    div { css { color = Color(VerifierColors.SLATE_400); fontSize = 12.px }; +"No valid DeviceRequest built yet." }
                }
            }

            "json" -> {
                if (props.transport == VerifierTransport.ANNEX_C) {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                            button {
                                css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_100); fontSize = 11.px; cursor = Cursor.pointer }
                                onClick = { copyWithFeedback("W3C JSON", props.previewW3cJson) }
                                +"📋 Copy W3C JSON"
                            }
                        }
                        textarea {
                            css { width = 100.pct; height = 240.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); borderRadius = 8.px; color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; fontSize = 11.px; padding = 10.px; resize = "vertical".unsafeCast<Resize>() }
                            readOnly = true
                            value = props.previewW3cJson
                        }
                    }
                } else {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                        div {
                            css { display = Display.flex; gap = 8.px; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                            span {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                +"Sample structure (session ID & ephemeral key generated on Invoke)"
                            }
                            div {
                                css { display = Display.flex; gap = 6.px }
                                button {
                                    css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                                    disabled = props.previewReaderEngagementHex.isEmpty()
                                    onClick = { props.onOpenInParser("/cbor#${props.previewReaderEngagementHex}") }
                                    +"↗ Open in CBOR Decoder"
                                }
                                button {
                                    css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_100); fontSize = 11.px; cursor = Cursor.pointer }
                                    disabled = props.previewReaderEngagementHex.isEmpty()
                                    onClick = { copyWithFeedback("ReaderEngagement Hex", props.previewReaderEngagementHex) }
                                    +"📋 Copy Hex"
                                }
                            }
                        }
                        val reItem = props.previewReaderEngagement
                        if (reItem != null) {
                            CborDiagnosticViewer {
                                diagText = Cdn.encode(reItem, CdnGeneratorOptions.Pretty)
                                maxHeight = 220.px
                            }
                        } else {
                            div { css { color = Color(VerifierColors.SLATE_400); fontSize = 12.px }; +"Sample ReaderEngagement unavailable." }
                        }
                        div {
                            css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 10.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300); lineHeight = 1.4.em }
                            if (props.transport == VerifierTransport.PROXIMITY_BLE_READER_QR) {
                                +"Reader QR URI Template:"
                                div {
                                    css { marginTop = 4.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SKY_400) }
                                    +"${ReaderEngagement.QR_URI_PREFIX}<base64url(ReaderEngagement)>"
                                }
                            } else {
                                val validScheme = validateAnnexAScheme(props.annexAScheme)
                                if (validScheme != null) {
                                    +"Launch URI Template:"
                                    div {
                                        css { marginTop = 4.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SKY_400) }
                                        +"$validScheme://<base64url(ReaderEngagement)>"
                                    }
                                } else {
                                    div {
                                        css { color = Color(VerifierColors.RED_400); fontWeight = FontWeight.bold }
                                        +"Invalid or disallowed Annex A URI scheme '${props.annexAScheme.trim()}'. Use a custom app scheme such as 'mdoc'."
                                    }
                                }
                            }
                        }
                    }
                }
            }

            "hex" -> {
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    div {
                        css { display = Display.flex; gap = 8.px; justifyContent = JustifyContent.spaceBetween; flexWrap = FlexWrap.wrap }
                        button {
                            css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                            disabled = props.previewDevReqHex.isEmpty()
                            onClick = { props.onOpenInParser("/mdocDeviceRequest#${props.previewDevReqHex}") }
                            +"↗ Open in DeviceRequest Parser"
                        }
                        button {
                            css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_100); fontSize = 11.px; cursor = Cursor.pointer }
                            disabled = props.previewDevReqHex.isEmpty()
                            onClick = { copyWithFeedback("CBOR Hex", props.previewDevReqHex) }
                            +"📋 Copy Hex"
                        }
                    }
                    textarea {
                        css { width = 100.pct; height = 220.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); borderRadius = 8.px; color = Color(VerifierColors.EMERALD_400); fontFamily = FontFamily.monospace; fontSize = 11.px; padding = 10.px; resize = "vertical".unsafeCast<Resize>() }
                        readOnly = true
                        value = props.previewDevReqHex
                    }
                }
            }
        }

        // Manual Annex C Response Decrypt Drawer
        if (props.transport == VerifierTransport.ANNEX_C) {
            button {
                css { padding = Padding(6.px, 10.px); borderRadius = 6.px; border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); background = Color(VerifierColors.SLATE_800); color = Color(VerifierColors.SLATE_300); fontSize = 11.px; cursor = Cursor.pointer }
                onClick = { showManualDecrypt = !showManualDecrypt }
                +if (showManualDecrypt) "▾ Hide Manual Annex C Response Decrypt" else "▸ Manual Annex C Response Decrypt (Paste JSON)"
            }
            if (showManualDecrypt) {
                div {
                    css { background = Color(VerifierColors.SLATE_800); borderRadius = 8.px; padding = 10.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    textarea {
                        css { width = 100.pct; height = 70.px; background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); borderRadius = 6.px; color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; fontSize = 11.px; padding = 8.px }
                        placeholder = "Paste {\"protocol\":\"org-iso-mdoc\",\"data\":{\"response\":\"...\"}} or raw base64url response..."
                        value = manualRespText
                        onChange = { manualRespText = it.target.value }
                    }
                    if (manualParseError.isNotEmpty()) {
                        div { css { color = Color(VerifierColors.RED_400); fontSize = 11.px }; +manualParseError }
                    }
                    button {
                        css { padding = Padding(6.px, 12.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.BLUE_600); color = Color("#ffffff"); fontSize = 12.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                        disabled = manualRespText.isBlank()
                        onClick = {
                            try {
                                manualParseError = ""
                                val raw = manualRespText.trim()
                                val respObj = if (raw.startsWith("{")) {
                                    val obj = Json.parseToJsonElement(raw).jsonObject
                                    when {
                                        obj.containsKey("protocol") && obj.containsKey("data") -> obj
                                        obj.containsKey("response") -> buildJsonObject {
                                            put("protocol", "org-iso-mdoc")
                                            put("data", obj)
                                        }
                                        else -> throw IllegalArgumentException("Expected JSON with 'data' or 'response'")
                                    }
                                } else {
                                    buildJsonObject {
                                        put("protocol", "org-iso-mdoc")
                                        put("data", buildJsonObject { put("response", raw) })
                                    }
                                }
                                props.onManualDecryptAnnexC(respObj)
                            } catch (e: Throwable) {
                                manualParseError = e.message ?: "Failed to parse JSON"
                            }
                        }
                        +"Decrypt & Verify Response →"
                    }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.sessionEncryptionSelector(
    selectedCurve: EcCurve,
    onChangeCurve: (EcCurve) -> Unit,
) {
    div {
        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); width = 110.px; flexShrink = number(0.0) }; +"Session Encryption:" }
        select {
            css {
                flexGrow = number(1.0)
                minWidth = 0.px
                maxWidth = 100.pct
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                borderRadius = 6.px
                color = Color(VerifierColors.SLATE_100)
                fontSize = 12.px
                padding = Padding(5.px, 8.px)
            }
            value = selectedCurve.name
            onChange = { ev ->
                EcCurve.entries.find { it.name == ev.target.value }?.let(onChangeCurve)
            }
            getSessionEncryptionAlgorithmOptions().forEach { opt ->
                option {
                    value = opt.id
                    disabled = !opt.browserSupported
                    +if (opt.browserSupported) opt.displayName else "${opt.displayName} (Unsupported in browser)"
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.bleWriteChunkSelector(
    bleMaxWriteSize: Int,
    onChangeBleMaxWriteSize: (Int) -> Unit,
) {
    div {
        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); width = 110.px; flexShrink = number(0.0) }; +"GATT Write Chunk:" }
        select {
            css {
                flexGrow = number(1.0)
                minWidth = 0.px
                maxWidth = 100.pct
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                borderRadius = 6.px
                color = Color(VerifierColors.SLATE_100)
                fontSize = 12.px
                padding = Padding(5.px, 8.px)
            }
            value = bleMaxWriteSize.toString()
            onChange = { ev ->
                ev.target.value.toIntOrNull()?.let { onChangeBleMaxWriteSize(it) }
            }
            option { value = "20"; +"20 bytes (Safest — 23-byte min ATT MTU)" }
            option { value = "180"; +"180 bytes (Default — Balanced)" }
            option { value = "244"; +"244 bytes (Fast — BLE Data Length Ext)" }
            option { value = "512"; +"512 bytes (Web Bluetooth Spec Max)" }
        }
    }
}

private fun react.ChildrenBuilder.summaryRow(k: String, v: String) {
    div {
        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; flexWrap = FlexWrap.wrap; gap = 8.px }
        span { css { color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +k }
        span { css { color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; overflowWrap = OverflowWrap.anywhere }; +v }
    }
}
