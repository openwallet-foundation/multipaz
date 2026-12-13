@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.wallet

import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.createNativeQrBarcodeDetectorOrNull
import org.multipaz.tools.frontend.verifier.decodeQrFromImageFile
import org.multipaz.tools.frontend.verifier.detectQrOnElement
import org.multipaz.tools.frontend.verifier.isWebcamAvailable
import org.w3c.dom.HTMLCanvasElement
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.video
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontWeight
import web.cssom.LineStyle
import web.cssom.Padding
import web.cssom.pct
import web.cssom.px
import web.html.HTMLInputElement
import web.html.HTMLVideoElement
import web.html.InputType
import kotlin.js.Promise
import kotlin.js.js

external interface WalletQrScannerControlProps : Props {
    var buttonLabel: String
    var uploadLabel: String
    var onDecoded: (String) -> Unit
    var onError: (String) -> Unit
}

/**
 * Shared webcam QR scanner and image-file QR decoder control reused across the URI Scheme and
 * Proximity BLE Reader QR panels.
 */
val WalletQrScannerControl = FC<WalletQrScannerControlProps> { props ->
    var cameraActive by useState(false)
    var cameraEngine by useState("")
    val videoRef = useRef<HTMLVideoElement>(null)
    val streamRef = useRef<dynamic>(null)
    val timerRef = useRef<Int>(null)
    val scanningRef = useRef<Boolean>(false)
    val disposedRef = useRef<Boolean>(false)

    fun stopTracks(stream: dynamic) {
        if (stream == null) return
        try {
            val tracks = stream.getTracks().unsafeCast<Array<dynamic>>()
            for (t in tracks) {
                t?.stop()
            }
        } catch (_: Exception) {
        }
    }

    fun stopCamera() {
        timerRef.current?.let { id ->
            window.clearInterval(id)
            timerRef.current = null
        }
        stopTracks(streamRef.current)
        streamRef.current = null
        videoRef.current?.let { v ->
            try {
                v.asDynamic().srcObject = null
            } catch (_: Exception) {
            }
        }
        scanningRef.current = false
        cameraActive = false
        cameraEngine = ""
    }

    useEffectWithCleanup(Unit) {
        disposedRef.current = false
        onCleanup {
            disposedRef.current = true
            stopCamera()
        }
    }

    fun startCamera() {
        if (!isWebcamAvailable()) {
            props.onError("Webcam scanning requires navigator.mediaDevices.getUserMedia over HTTPS or localhost.")
            return
        }
        stopCamera()
        cameraActive = true
        mainScope.launch {
            try {
                val constraints = js("({ video: { facingMode: 'environment' }, audio: false })")
                val mediaDevices = window.navigator.asDynamic().mediaDevices
                val stream = mediaDevices.getUserMedia(constraints).unsafeCast<Promise<dynamic>>().await()
                if (disposedRef.current == true) {
                    stopTracks(stream)
                    return@launch
                }
                streamRef.current = stream
                val vEl = videoRef.current
                if (vEl == null) {
                    stopCamera()
                    return@launch
                }
                vEl.asDynamic().srcObject = stream
                try {
                    vEl.asDynamic().play().unsafeCast<Promise<dynamic>>().await()
                } catch (_: Exception) {
                }

                val detector = createNativeQrBarcodeDetectorOrNull()
                if (disposedRef.current == true || streamRef.current !== stream) {
                    stopTracks(stream)
                    return@launch
                }
                cameraEngine = if (detector != null) "BarcodeDetector" else "jsQR"
                val canvas = document.createElement("canvas") as HTMLCanvasElement
                timerRef.current = window.setInterval(
                    handler = {
                        if (disposedRef.current == true || scanningRef.current == true) {
                            return@setInterval
                        }
                        val v = videoRef.current ?: return@setInterval
                        val dyn = v.asDynamic()
                        val vw = (dyn.videoWidth as? Number)?.toInt() ?: 0
                        val vh = (dyn.videoHeight as? Number)?.toInt() ?: 0
                        val ready = (dyn.readyState as? Number)?.toInt() ?: 0
                        if (vw <= 0 || vh <= 0 || ready < 2) {
                            return@setInterval
                        }
                        scanningRef.current = true
                        mainScope.launch {
                            try {
                                val text = detectQrOnElement(
                                    source = dyn,
                                    sourceWidth = vw,
                                    sourceHeight = vh,
                                    canvas = canvas,
                                    nativeDetector = detector,
                                    maxCanvasEdge = 960,
                                    fallbackToJsQrWhenNativeEmpty = true,
                                )
                                if (text != null && disposedRef.current != true) {
                                    stopCamera()
                                    props.onDecoded(text)
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {
                            } finally {
                                scanningRef.current = false
                            }
                        }
                    },
                    timeout = 220,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                stopCamera()
                props.onError(e.message ?: "Failed to start webcam QR scanner")
            }
        }
    }

    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
        div {
            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
            button {
                css {
                    padding = Padding(7.px, 12.px)
                    borderRadius = 8.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                    background = Color(if (cameraActive) VerifierColors.RED_400 else VerifierColors.SLATE_800)
                    color = Color(if (cameraActive) "#020617" else VerifierColors.SLATE_100)
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                }
                onClick = {
                    if (cameraActive) stopCamera() else startCamera()
                }
                +if (cameraActive) "Stop Camera" else props.buttonLabel
            }

            span {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                +props.uploadLabel
            }
            input {
                type = "file".unsafeCast<InputType>()
                accept = "image/png,image/jpeg,image/webp,image/gif,image/bmp"
                onChange = { event ->
                    val inputEl = event.target.unsafeCast<HTMLInputElement>()
                    val file = inputEl.files?.item(0)
                    if (file != null) {
                        mainScope.launch {
                            try {
                                val decoded = decodeQrFromImageFile(file)
                                if (decoded != null) {
                                    props.onDecoded(decoded)
                                } else {
                                    props.onError("No QR code could be detected in '${file.name}'.")
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                props.onError(e.message ?: "Failed decoding QR image")
                            } finally {
                                inputEl.value = ""
                            }
                        }
                    }
                }
            }
        }

        if (cameraActive) {
            div {
                css {
                    background = Color("#020617")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 8.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                video {
                    ref = videoRef
                    asDynamic().playsInline = true
                    muted = true
                    css {
                        width = 100.pct
                        maxWidth = 360.px
                        borderRadius = 6.px
                        background = Color("#000000")
                    }
                }
                if (cameraEngine.isNotBlank()) {
                    span {
                        css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                        +"Scanning via $cameraEngine..."
                    }
                }
            }
        }
    }
}
