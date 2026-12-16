@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.wallet

import emotion.react.css
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.mdoc.transport.WebMdocTransportFactory
import org.multipaz.mdoc.transport.isWebBluetoothAvailable
import org.multipaz.presentment.Iso18013Presentment
import org.multipaz.presentment.Iso18013ReaderQrPresentment
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.verifier.QrCodeSvg
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.util.UUID
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Auto
import web.cssom.Border
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.WordBreak
import web.cssom.pct
import web.cssom.px
import web.html.HTMLInputElement
import web.html.InputType

internal data class BleDeviceEngagementSession(
    val serviceUuid: UUID,
    val eDeviceKey: EcPrivateKey,
    val deviceEngagement: DeviceEngagement,
    val deviceEngagementItem: DataItem,
    val qrUri: String,
)

/**
 * Builds an ISO/IEC 18013-5 BLE Device Engagement QR session for Web Bluetooth GATT Central mode.
 *
 * Omits an explicit `version` so [DeviceEngagement.Builder] automatically selects `"1.1"` when
 * capabilities are present.
 */
internal fun createBleDeviceEngagementSession(
    eDeviceKey: EcPrivateKey,
    serviceUuid: UUID = UUID.randomUUID(),
): BleDeviceEngagementSession {
    val engagement = buildDeviceEngagement(
        eDeviceKey = eDeviceKey.publicKey,
    ) {
        addConnectionMethod(MdocConnectionMethod.Ble.GattCentral(uuid = serviceUuid))
        addCapability(Capability.READER_AUTH_ALL_SUPPORT, Simple.TRUE)
        addCapability(Capability.EXTENDED_REQUEST_SUPPORT, Simple.TRUE)
    }
    val deItem = engagement.toDataItem()
    val qrUri = "${DeviceEngagement.QR_URI_PREFIX}${Cbor.encode(deItem).toByteArray().toBase64Url()}"
    return BleDeviceEngagementSession(
        serviceUuid = serviceUuid,
        eDeviceKey = eDeviceKey,
        deviceEngagement = engagement,
        deviceEngagementItem = deItem,
        qrUri = qrUri,
    )
}

external interface WalletProximityBlePanelProps : Props {
    var runtime: WebWalletRuntime
    var presentmentSource: SimplePresentmentSource
    var pendingReaderQrUri: String?
    var onConsumePendingReaderQrUri: () -> Unit
    var onLogEvent: (String) -> Unit
}

/**
 * ISO/IEC 18013-5 Web Bluetooth proximity presentment panel supporting both Device QR
 * (`mdoc:...`) and 2nd Edition Reader QR (`mdocreader:...`) using BLE Central Client mode.
 */
val WalletProximityBlePanel = FC<WalletProximityBlePanelProps> { props ->
    val bleSupported = isWebBluetoothAvailable()
    var mode by useState("device_qr") // "device_qr" or "reader_qr"
    var deviceSession by useState<BleDeviceEngagementSession?>(null)
    val deviceSessionRef = useRef<BleDeviceEngagementSession>(null)
    val deviceSessionConsumedRef = useRef<Boolean>(false)
    val activeJobRef = useRef<Job>(null)
    val activeTransportRef = useRef<MdocTransport>(null)
    val disposedRef = useRef<Boolean>(false)

    var readerQrInput by useState("")
    var statusText by useState<String?>(null)
    var errorText by useState<String?>(null)
    var busy by useState(false)

    fun closeDeviceSessionIfUnconsumed() {
        val current = deviceSessionRef.current
        val consumed = deviceSessionConsumedRef.current == true
        deviceSessionRef.current = null
        deviceSession = null
        if (current != null && !consumed) {
            try {
                current.eDeviceKey.close()
            } catch (_: Exception) {
            }
        }
    }

    fun regenerateDeviceQr() {
        closeDeviceSessionIfUnconsumed()
        deviceSessionConsumedRef.current = false
        mainScope.launch {
            var createdKey: EcPrivateKey? = null
            try {
                val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
                createdKey = eDeviceKey
                val created = createBleDeviceEngagementSession(eDeviceKey = eDeviceKey)
                if (disposedRef.current == true) {
                    eDeviceKey.close()
                    return@launch
                }
                createdKey = null
                deviceSessionRef.current = created
                deviceSession = created
            } catch (e: CancellationException) {
                createdKey?.close()
                throw e
            } catch (e: Exception) {
                createdKey?.close()
                errorText = e.message ?: "Failed creating DeviceEngagement QR"
            }
        }
    }

    useEffectWithCleanup(Unit) {
        disposedRef.current = false
        regenerateDeviceQr()
        onCleanup {
            disposedRef.current = true
            activeJobRef.current?.cancel()
            activeJobRef.current = null
            activeTransportRef.current?.let { t ->
                mainScope.launch(NonCancellable) {
                    try {
                        t.close()
                    } catch (_: Exception) {
                    }
                }
            }
            activeTransportRef.current = null
            closeDeviceSessionIfUnconsumed()
        }
    }

    useEffect(props.pendingReaderQrUri) {
        val incoming = props.pendingReaderQrUri
        if (!incoming.isNullOrBlank()) {
            mode = "reader_qr"
            readerQrInput = incoming
            errorText = null
            statusText = "Loaded Reader QR URI. Click 'Connect & Present via Web Bluetooth' when ready."
            props.onConsumePendingReaderQrUri()
        }
    }

    fun startDeviceQrConnect() {
        val current = deviceSessionRef.current ?: return
        if (!bleSupported) {
            errorText = "Web Bluetooth (navigator.bluetooth) is unavailable in this browser/context."
            return
        }
        if (deviceSessionConsumedRef.current == true) {
            regenerateDeviceQr()
            errorText = "Previous engagement session key was consumed. Present the newly generated QR code."
            return
        }
        deviceSessionConsumedRef.current = true
        busy = true
        errorText = null
        statusText = "Requesting reader GATT service (${current.serviceUuid}) via Web Bluetooth..."
        props.onLogEvent("BLE Device QR: initiating Web Bluetooth GATT Central connection (${current.serviceUuid})")

        // Must use UNDISPATCHED so transport.open() triggers navigator.bluetooth.requestDevice()
        // within the click handler's transient user activation window.
        val job = mainScope.launch(start = CoroutineStart.UNDISPATCHED) {
            var transport: MdocTransport? = null
            try {
                val t = WebMdocTransportFactory().createTransport(
                    connectionMethod = MdocConnectionMethod.Ble.GattCentral(uuid = current.serviceUuid),
                    role = MdocRole.MDOC,
                    options = MdocTransportOptions(bleUseL2CAP = false),
                )
                transport = t
                activeTransportRef.current = t
                t.open(eSenderKeyBytes = current.deviceEngagement.eDeviceKeyBytes)
                statusText = "Connected to reader over BLE. Waiting for encrypted DeviceRequest..."
                props.onLogEvent("BLE Device QR: GATT connected, waiting for DeviceRequest")

                Iso18013Presentment(
                    transport = t,
                    eDeviceKey = current.eDeviceKey,
                    deviceEngagement = current.deviceEngagementItem,
                    handover = Simple.NULL,
                    source = props.presentmentSource,
                    keyAgreementPossible = listOf(current.eDeviceKey.curve),
                    onWaitingForRequest = {
                        statusText = "Waiting for reader DeviceRequest over BLE..."
                    },
                    onWaitingForUserInput = {
                        statusText = "Awaiting consent confirmation..."
                    },
                    onSendingResponse = {
                        statusText = "Sending encrypted DeviceResponse over BLE..."
                    },
                )
                statusText = "Proximity BLE Device QR presentment completed."
                props.onLogEvent("BLE Device QR: presentment completed successfully")
            } catch (e: PresentmentCanceledException) {
                statusText = null
                errorText = "Presentment canceled by user."
                props.onLogEvent("BLE Device QR: canceled by user")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                statusText = null
                val msg = e.message ?: e::class.simpleName ?: "BLE presentment error"
                errorText = msg
                props.onLogEvent("BLE Device QR error: $msg")
            } finally {
                withContext(NonCancellable) {
                    activeTransportRef.current = null
                    try {
                        transport?.close()
                    } catch (_: Exception) {
                    }
                    try {
                        current.eDeviceKey.close()
                    } catch (_: Exception) {
                    }
                    if (disposedRef.current != true) {
                        busy = false
                        regenerateDeviceQr()
                    }
                }
            }
        }
        activeJobRef.current = job
    }

    fun startReaderQrConnect() {
        if (!bleSupported) {
            errorText = "Web Bluetooth (navigator.bluetooth) is unavailable in this browser/context."
            return
        }
        val normalized = try {
            val u = WebWalletBridge.normalizeIncomingWalletUri(readerQrInput)
            require(WebWalletBridge.classifyWalletUri(u) == WalletUriKind.MDOC_READER_QR) {
                "Expected a 2nd Edition Reader QR URI starting with '${ReaderEngagement.QR_URI_PREFIX}'"
            }
            u
        } catch (e: IllegalArgumentException) {
            errorText = e.message ?: "Invalid Reader QR URI"
            return
        }

        // Validate ReaderEngagement payload before starting async connection
        try {
            val payload = normalized.substring(ReaderEngagement.QR_URI_PREFIX.length).fromBase64Url()
            ReaderEngagement.fromDataItem(
                dataItem = Cbor.decode(ByteString(payload)),
                engagementType = MdocEngagementType.READER_QR,
            )
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            errorText = "Invalid ReaderEngagement payload: ${e.message ?: e::class.simpleName}"
            return
        }

        busy = true
        errorText = null
        statusText = "Starting Web Bluetooth Reader QR connection..."
        props.onLogEvent("BLE Reader QR: starting Iso18013ReaderQrPresentment (GattCentral)")

        val job = mainScope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                Iso18013ReaderQrPresentment(
                    uri = normalized,
                    source = props.presentmentSource,
                    transportFactory = WebMdocTransportFactory(),
                    options = MdocTransportOptions(bleUseL2CAP = false),
                    preferredConnectionMethodOrder = listOf("ble:gatt_central:"),
                    bleDirectL2capEnabled = false,
                    onConnecting = {
                        statusText = "Connecting to reader BLE GATT server..."
                    },
                    onWaitingForRequest = {
                        statusText = "Connected! Waiting for reader DeviceRequest..."
                    },
                    onWaitingForUserInput = {
                        statusText = "Awaiting consent confirmation..."
                    },
                    onSendingResponse = {
                        statusText = "Sending encrypted DeviceResponse over BLE..."
                    },
                )
                statusText = "Reader QR BLE presentment completed."
                props.onLogEvent("BLE Reader QR: presentment completed successfully")
            } catch (e: PresentmentCanceledException) {
                statusText = null
                errorText = "Presentment canceled by user."
                props.onLogEvent("BLE Reader QR: canceled by user")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                statusText = null
                val msg = e.message ?: e::class.simpleName ?: "Reader QR BLE error"
                errorText = msg
                props.onLogEvent("BLE Reader QR error: $msg")
            } finally {
                withContext(NonCancellable) {
                    if (disposedRef.current != true) {
                        busy = false
                    }
                }
            }
        }
        activeJobRef.current = job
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

        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; flexWrap = FlexWrap.wrap; gap = 8.px; alignItems = AlignItems.center }
            span {
                css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color("#ffffff") }
                +"ISO/IEC 18013-5 Proximity BLE (Web Bluetooth Central Client)"
            }
            span {
                css {
                    fontSize = 11.px
                    padding = Padding(3.px, 8.px)
                    borderRadius = 999.px
                    background = Color(if (bleSupported) "#064e3b" else "#451a03")
                    color = Color(if (bleSupported) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                }
                +if (bleSupported) "navigator.bluetooth Available" else "Web Bluetooth Unavailable"
            }
        }

        p {
            css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
            +(
                "Web browsers can act as a Bluetooth GATT Central Client connecting to a reader advertising an " +
                    "mdoc BLE service (Chrome/Edge on HTTPS or localhost). BLE Peripheral Server advertising " +
                    "(multipaz-bthci) is deferred to a future release."
                )
        }

        // Mode switcher
        div {
            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
            listOf(
                "device_qr" to "Device QR (mdoc:...)",
                "reader_qr" to "2nd Ed. Reader QR (mdocreader:...)",
            ).forEach { (id, title) ->
                val active = mode == id
                button {
                    disabled = busy
                    css {
                        padding = Padding(7.px, 12.px)
                        borderRadius = 8.px
                        border = Border(
                            1.px,
                            LineStyle.solid,
                            Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700),
                        )
                        background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_900)
                        color = Color("#ffffff")
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = if (busy) Cursor.notAllowed else Cursor.pointer
                    }
                    onClick = {
                        mode = id
                        errorText = null
                    }
                    +title
                }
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
                }
                +msg
            }
        }

        statusText?.let { msg ->
            div {
                css {
                    background = Color("#172554")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.BLUE_500))
                    borderRadius = 8.px
                    padding = 10.px
                    fontSize = 12.px
                    color = Color("#bfdbfe")
                }
                +msg
            }
        }

        if (mode == "device_qr") {
            val session = deviceSession
            if (session != null) {
                div {
                    css {
                        display = Display.flex
                        gap = 16.px
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                    }
                    div {
                        css { background = Color("#ffffff"); padding = 10.px; borderRadius = 10.px }
                        QrCodeSvg {
                            content = session.qrUri
                            sizePx = 200
                        }
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px; flexGrow = web.cssom.number(1.0); minWidth = 220.px }
                        span {
                            css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                            +"1. Have your reader/verifier (e.g. /verifier Proximity BLE Device QR) scan this DeviceEngagement QR."
                        }
                        span {
                            css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                            +"2. Start BLE advertising on the reader, then click the button below to pair via Web Bluetooth."
                        }
                        span {
                            css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SKY_400) }
                            +"Service UUID (GattCentral): ${session.serviceUuid}"
                        }
                        div {
                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                            button {
                                disabled = !bleSupported || busy
                                css {
                                    padding = Padding(9.px, 14.px)
                                    borderRadius = 8.px
                                    border = web.cssom.None.none
                                    background = Color(
                                        if (bleSupported && !busy) VerifierColors.EMERALD_600 else VerifierColors.SLATE_700
                                    )
                                    color = Color("#ffffff")
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = if (bleSupported && !busy) Cursor.pointer else Cursor.notAllowed
                                }
                                onClick = { startDeviceQrConnect() }
                                +if (busy) "Connecting / Presenting..." else "Connect to Reader via Web Bluetooth"
                            }
                            button {
                                disabled = busy
                                css {
                                    padding = Padding(9.px, 12.px)
                                    borderRadius = 8.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.SLATE_300)
                                    fontSize = 12.px
                                    cursor = if (busy) Cursor.notAllowed else Cursor.pointer
                                }
                                onClick = { regenerateDeviceQr() }
                                +"Regenerate Device QR"
                            }
                        }
                        pre {
                            css {
                                margin = 0.px
                                padding = 6.px
                                borderRadius = 6.px
                                background = Color(VerifierColors.SLATE_900)
                                fontSize = 10.px
                                fontFamily = FontFamily.monospace
                                color = Color(VerifierColors.SLATE_400)
                                wordBreak = WordBreak.breakAll
                                maxHeight = 56.px
                                overflowY = Auto.auto
                            }
                            +session.qrUri
                        }
                    }
                }
            }
        } else {
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                WalletQrScannerControl {
                    buttonLabel = "Scan Reader QR with Camera"
                    uploadLabel = "or upload Reader QR image:"
                    onDecoded = { decoded ->
                        readerQrInput = decoded
                        errorText = null
                        statusText = "Decoded QR into Reader QR input."
                    }
                    onError = { err -> errorText = err }
                }
                input {
                    type = "text".unsafeCast<InputType>()
                    placeholder = "Paste Reader QR URI (mdocreader:... or web+mdocreader:...)"
                    value = readerQrInput
                    css {
                        width = 100.pct
                        boxSizing = BoxSizing.borderBox
                        padding = 8.px
                        borderRadius = 8.px
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 12.px
                    }
                    onChange = { event ->
                        readerQrInput = event.target.unsafeCast<HTMLInputElement>().value
                    }
                }
                div {
                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    button {
                        disabled = !bleSupported || busy || readerQrInput.isBlank()
                        css {
                            padding = Padding(9.px, 14.px)
                            borderRadius = 8.px
                            border = web.cssom.None.none
                            background = Color(
                                if (bleSupported && !busy && readerQrInput.isNotBlank()) {
                                    VerifierColors.EMERALD_600
                                } else {
                                    VerifierColors.SLATE_700
                                }
                            )
                            color = Color("#ffffff")
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = if (bleSupported && !busy) Cursor.pointer else Cursor.notAllowed
                        }
                        onClick = { startReaderQrConnect() }
                        +if (busy) "Connecting / Presenting..." else "Connect & Present via Web Bluetooth"
                    }
                }
            }
        }
    }
}
