@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import emotion.react.css
import kotlinx.browser.document
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.verifier.isWebcamAvailable
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.video
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BorderRadius
import web.cssom.BoxShadow
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.integer
import web.cssom.pct
import web.cssom.px
import web.html.HTMLCanvasElement
import web.html.HTMLVideoElement
import kotlin.js.Promise
import kotlin.math.min

/**
 * Returns `true` if live webcam capture (`navigator.mediaDevices.getUserMedia`) is supported.
 */
fun isLiveCameraCaptureAvailable(): Boolean = isWebcamAvailable()

external interface CameraCaptureModalProps : Props {
    var isOpen: Boolean
    var fieldLabel: String
    var aspectPortrait: Boolean
    var onClose: () -> Unit
    var onCaptured: (base64Jpeg: String, byteSize: Int, dataUri: String) -> Unit
}

/**
 * Webcam capture modal with front/rear camera switching, 3:4 portrait framing guide, and
 * client-side JPEG cropping/resizing (<= 600px width, quality 0.88).
 */
val CameraCaptureModal: FC<CameraCaptureModalProps> = FC { props ->
    // Declare all hooks unconditionally before returning early when props.isOpen is false.
    val videoRef = useRef<HTMLVideoElement>(null)
    val streamRef = useRef<dynamic>(null)
    var facingMode by useState("user")
    var errorMsg by useState<String?>(null)
    var starting by useState(true)

    fun stopActiveStream() {
        val current = streamRef.current
        if (current != null) {
            try {
                val tracks = current.getTracks()
                val len = (tracks.length as Number).toInt()
                for (i in 0 until len) {
                    tracks[i].stop()
                }
            } catch (_: Throwable) {
            }
            streamRef.current = null
        }
        videoRef.current?.asDynamic()?.srcObject = null
    }

    useEffectWithCleanup(props.isOpen, facingMode) {
        if (props.isOpen) {
            starting = true
            errorMsg = null
            var cancelled = false
            val job = mainScope.launch {
                try {
                    val mediaDevices = js("navigator.mediaDevices")
                    if (mediaDevices == null || mediaDevices.getUserMedia == null) {
                        errorMsg = "Camera access requires navigator.mediaDevices.getUserMedia over HTTPS or localhost."
                        starting = false
                        return@launch
                    }
                    val constraints: dynamic = js("({})")
                    val videoOpts: dynamic = js("({})")
                    videoOpts.facingMode = facingMode
                    videoOpts.width = js("({ ideal: 720 })")
                    videoOpts.height = js("({ ideal: 960 })")
                    constraints.video = videoOpts
                    constraints.audio = false
                    val stream = mediaDevices.getUserMedia(constraints).unsafeCast<Promise<dynamic>>().await()
                    if (cancelled) {
                        val tracks = stream.getTracks()
                        val len = (tracks.length as Number).toInt()
                        for (i in 0 until len) {
                            tracks[i].stop()
                        }
                        return@launch
                    }
                    stopActiveStream()
                    streamRef.current = stream
                    val vid = videoRef.current
                    if (vid != null) {
                        vid.asDynamic().srcObject = stream
                        vid.asDynamic().play()
                    }
                    starting = false
                } catch (e: Throwable) {
                    if (!cancelled) {
                        errorMsg = e.message ?: "Unable to access camera."
                        starting = false
                    }
                }
            }
            onCleanup {
                cancelled = true
                job.cancel()
                stopActiveStream()
            }
        } else {
            onCleanup {}
        }
    }

    if (!props.isOpen) return@FC

    fun captureFrame() {
        val vid = videoRef.current ?: return
        val vw = vid.videoWidth
        val vh = vid.videoHeight
        if (vw <= 0 || vh <= 0) {
            errorMsg = "Camera stream is not ready yet."
            return
        }
        val targetAspect = if (props.aspectPortrait) 3.0 / 4.0 else vw.toDouble() / vh.toDouble()
        val srcAspect = vw.toDouble() / vh.toDouble()
        val (sx, sy, sw, sh) = if (srcAspect > targetAspect) {
            val cropW = (vh * targetAspect).toInt()
            listOf((vw - cropW) / 2, 0, cropW, vh)
        } else {
            val cropH = (vw / targetAspect).toInt()
            listOf(0, (vh - cropH) / 2, vw, cropH)
        }
        val outW = min(600, sw)
        val outH = (outW / targetAspect).toInt().coerceAtLeast(1)
        val canvas = document.createElement("canvas").unsafeCast<HTMLCanvasElement>()
        canvas.width = outW
        canvas.height = outH
        val ctx = canvas.asDynamic().getContext("2d")
        ctx.drawImage(vid, sx, sy, sw, sh, 0, 0, outW, outH)
        val dataUrl = canvas.asDynamic().toDataURL("image/jpeg", 0.88) as String
        val commaIdx = dataUrl.indexOf(',')
        if (commaIdx < 0) {
            errorMsg = "Failed to encode captured image."
            return
        }
        val base64 = dataUrl.substring(commaIdx + 1)
        val approxBytes = (base64.length * 3) / 4 - (if (base64.endsWith("==")) 2 else if (base64.endsWith("=")) 1 else 0)
        stopActiveStream()
        props.onCaptured(base64, approxBytes.coerceAtLeast(0), dataUrl)
        props.onClose()
    }

    div {
        css {
            position = Position.fixed
            inset = 0.px
            zIndex = integer(1200)
            background = Color("rgba(2, 6, 23, 0.82)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
        }
        onClick = { props.onClose() }

        div {
            css {
                width = 100.pct
                maxWidth = 520.px
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 14.px
                padding = 20.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.65)"))
            }
            onClick = { it.stopPropagation() }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                }
                h3 {
                    css {
                        margin = 0.px
                        fontSize = 18.px
                        color = Color("#f1f5f9")
                    }
                    +"Capture ${props.fieldLabel}"
                }
                button {
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color("#94a3b8")
                        fontSize = 20.px
                        cursor = Cursor.pointer
                        padding = Padding(4.px, 8.px)
                    }
                    onClick = { props.onClose() }
                    +"✕"
                }
            }

            div {
                css {
                    position = Position.relative
                    width = 100.pct
                    background = Color("#020617")
                    borderRadius = 10.px
                    overflow = Overflow.hidden
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    display = Display.flex
                    alignItems = AlignItems.center
                    justifyContent = JustifyContent.center
                    minHeight = 300.px
                }
                video {
                    ref = videoRef
                    autoPlay = true
                    muted = true
                    asDynamic().playsInline = true
                    css {
                        width = 100.pct
                        maxHeight = 380.px
                        objectFit = ObjectFit.cover
                        display = if (errorMsg == null) Display.block else "none".unsafeCast<Display>()
                    }
                }
                if (props.aspectPortrait && errorMsg == null && !starting) {
                    div {
                        css {
                            position = Position.absolute
                            width = 52.pct
                            height = 82.pct
                            border = Border(2.px, LineStyle.dashed, Color("rgba(241, 245, 249, 0.72)"))
                            borderRadius = 999.px.unsafeCast<BorderRadius>()
                            asDynamic().pointerEvents = "none"
                        }
                    }
                    span {
                        css {
                            position = Position.absolute
                            bottom = 10.px
                            background = Color("rgba(15, 23, 42, 0.85)")
                            color = Color("#cbd5e1")
                            fontSize = 11.px
                            padding = Padding(4.px, 10.px)
                            borderRadius = 6.px
                        }
                        +"Auto-cropped to 3:4 portrait JPEG (≤ 600px)"
                    }
                }
                if (starting && errorMsg == null) {
                    p {
                        css { color = Color("#94a3b8"); fontSize = 14.px }
                        +"Starting camera…"
                    }
                }
                if (errorMsg != null) {
                    p {
                        css { color = Color("#fca5a5"); fontSize = 14.px; padding = 16.px }
                        +errorMsg!!
                    }
                }
            }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.center
                    gap = 10.px
                }
                button {
                    css {
                        padding = Padding(9.px, 14.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        background = Color("#0f172a")
                        color = Color("#e2e8f0")
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { facingMode = if (facingMode == "user") "environment" else "user" }
                    +"⇄ Switch Camera"
                }
                button {
                    disabled = starting || errorMsg != null
                    css {
                        padding = Padding(9.px, 18.px)
                        borderRadius = 8.px
                        border = None.none
                        background = Color(if (starting || errorMsg != null) "#334155" else "#2563eb")
                        color = Color("#ffffff")
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = if (starting || errorMsg != null) Cursor.notAllowed else Cursor.pointer
                    }
                    onClick = { captureFrame() }
                    +"Capture Photo"
                }
                button {
                    css {
                        padding = Padding(9.px, 14.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        background = Color("transparent")
                        color = Color("#94a3b8")
                        fontSize = 13.px
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"Cancel"
                }
            }

            p {
                css {
                    margin = 0.px
                    fontSize = 12.px
                    color = Color("#64748b")
                    textAlign = web.cssom.TextAlign.center
                }
                +"On mobile auth sheets without live webcam access, \"Take Photo\" opens the native device camera directly."
            }
        }
    }
}
