@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.mdoc.transport.MdocTransportStats
import org.multipaz.mdoc.transport.WebMdocTransportFactory
import org.multipaz.mdoc.transport.isWebBluetoothAvailable
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.util.toHex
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
import react.dom.html.ReactHTML.video
import react.useEffect
import react.useEffectWithCleanup
import react.useRef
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
import web.cssom.ObjectFit
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.Resize
import web.cssom.TextAlign
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.HTMLVideoElement
import web.html.InputType
import kotlin.js.Promise
import kotlin.time.Clock

external interface ProximityBleDeviceQrModalProps : Props {
    var isOpen: Boolean
    var bleMaxWriteSize: Int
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

private enum class ProximityBleDeviceQrPhase(val stepIndex: Int) {
    SCANNING(1),
    ENGAGEMENT_READY(2),
    CONNECTING(3),
    SENDING_REQUEST(4),
    WAITING_RESPONSE(5),
    VERIFYING(6),
    FAILED(-1),
}

private data class CameraDeviceOption(
    val deviceId: String,
    val label: String,
)

private fun jsBuildCameraConstraints(deviceId: String?): dynamic {
    val video = js("({})")
    if (!deviceId.isNullOrBlank()) {
        val exactObj = js("({})")
        exactObj.exact = deviceId
        video.deviceId = exactObj
    } else {
        val facingObj = js("({})")
        facingObj.ideal = "environment"
        video.facingMode = facingObj
    }
    val widthObj = js("({})")
    widthObj.ideal = 1280
    val heightObj = js("({})")
    heightObj.ideal = 720
    video.width = widthObj
    video.height = heightObj

    val constraints = js("({})")
    constraints.video = video
    constraints.audio = false
    return constraints
}

val ProximityBleDeviceQrModal: FC<ProximityBleDeviceQrModalProps> = FC { props ->
    var phase by useState(ProximityBleDeviceQrPhase.SCANNING)
    var parsedEngagement by useState<ParsedDeviceQrEngagement?>(null)
    var manualQrInput by useState("")
    var errorMessage by useState("")
    var scanHint by useState("")
    var cameraError by useState("")
    var cameraActive by useState(false)
    var cameras by useState<List<CameraDeviceOption>>(emptyList())
    var selectedCameraId by useState("")
    var scannerEngineLabel by useState("Initializing...")
    var modalTab by useState("connect") // "connect" | "cbor"
    var copiedUri by useState(false)
    var copiedEngHex by useState(false)
    var transportStats by useState<MdocTransportStats?>(null)
    var isDecodingImage by useState(false)

    val videoRef = useRef<HTMLVideoElement>(null)
    val activeStreamRef = useRef<Any>(null)
    val scanTimerRef = useRef<Int>(null)
    val scanningFrameRef = useRef(false)
    val disposedRef = useRef(false)
    val cameraWantedRef = useRef(false)
    val nativeDetectorRef = useRef<Any>(null)
    val offscreenCanvasRef = useRef<org.w3c.dom.HTMLCanvasElement>(null)
    val activeJobRef = useRef<Job>(null)
    val activeTransportRef = useRef<MdocTransport>(null)
    val cameraGenRef = useRef(0)
    val cameraJobRef = useRef<Job>(null)
    val imageJobRef = useRef<Job>(null)

    fun stopStreamTracks(stream: Any?) {
        if (stream == null) return
        try {
            val tracks = stream.asDynamic().getTracks().unsafeCast<Array<dynamic>>()
            for (track in tracks) {
                try {
                    track.stop()
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
        }
    }

    fun stopCamera() {
        cameraGenRef.current = (cameraGenRef.current ?: 0) + 1
        cameraJobRef.current?.cancel()
        cameraJobRef.current = null
        cameraWantedRef.current = false
        scanTimerRef.current?.let { id ->
            window.clearInterval(id)
        }
        scanTimerRef.current = null
        scanningFrameRef.current = false
        val stream = activeStreamRef.current
        activeStreamRef.current = null
        stopStreamTracks(stream)
        videoRef.current?.let { v ->
            try {
                v.asDynamic().srcObject = null
            } catch (_: Throwable) {
            }
        }
        if (disposedRef.current != true) {
            cameraActive = false
        }
    }

    fun teardownActiveSession() {
        imageJobRef.current?.cancel()
        imageJobRef.current = null
        activeJobRef.current?.cancel()
        activeJobRef.current = null
        val t = activeTransportRef.current
        activeTransportRef.current = null
        if (t != null) {
            mainScope.launch {
                try {
                    t.close()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun handleDetectedQrString(rawText: String, fromLiveCamera: Boolean) {
        val trimmed = rawText.trim()
        val lower = trimmed.lowercase()
        if (
            fromLiveCamera &&
            (!lower.startsWith(DeviceEngagement.QR_URI_PREFIX) ||
                lower.startsWith("${DeviceEngagement.QR_URI_PREFIX}//"))
        ) {
            scanHint = if (lower.startsWith(ReaderEngagement.QR_URI_PREFIX)) {
                "Ignored Reader QR code ('${ReaderEngagement.QR_URI_PREFIX}...') — " +
                    "expected Device QR ('${DeviceEngagement.QR_URI_PREFIX}...')"
            } else {
                "Ignored non-Device-QR code (expected '${DeviceEngagement.QR_URI_PREFIX}...')"
            }
            return
        }
        stopCamera()
        try {
            val parsed = parseDeviceEngagementQrInput(trimmed)
            parsedEngagement = parsed
            manualQrInput = trimmed
            modalTab = "connect"
            errorMessage = ""
            scanHint = ""
            copiedUri = false
            copiedEngHex = false
            transportStats = null
            phase = ProximityBleDeviceQrPhase.ENGAGEMENT_READY
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            errorMessage = "Failed to decode DeviceEngagement: ${e.message ?: e}"
        }
    }

    fun startCamera(overrideDeviceId: String? = null) {
        if (!isWebcamAvailable()) {
            cameraError = "Webcam API (navigator.mediaDevices.getUserMedia) is unavailable in this browser."
            scannerEngineLabel = "Unavailable"
            return
        }
        stopCamera()
        val gen = (cameraGenRef.current ?: 0) + 1
        cameraGenRef.current = gen
        cameraWantedRef.current = true
        cameraError = ""
        scanHint = ""
        scannerEngineLabel = "Starting camera..."

        val requestedDeviceId = overrideDeviceId ?: selectedCameraId.ifEmpty { null }
        cameraJobRef.current = mainScope.launch {
            var stream: Any? = null
            try {
                val mediaDevices = window.navigator.asDynamic().mediaDevices
                val constraints = jsBuildCameraConstraints(requestedDeviceId)
                stream = mediaDevices.getUserMedia(constraints).unsafeCast<Promise<Any>>().await()
                if (disposedRef.current == true || cameraWantedRef.current != true || cameraGenRef.current != gen) {
                    stopStreamTracks(stream)
                    return@launch
                }
                val priorStream = activeStreamRef.current
                if (priorStream != null && priorStream !== stream) {
                    stopStreamTracks(priorStream)
                }
                activeStreamRef.current = stream

                val videoEl = videoRef.current
                if (videoEl != null) {
                    val vd = videoEl.asDynamic()
                    vd.srcObject = stream
                    try {
                        (vd.play() as? Promise<Any?>)?.await()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (_: Throwable) {
                    }
                }
                if (disposedRef.current == true || cameraWantedRef.current != true || cameraGenRef.current != gen) {
                    if (cameraGenRef.current != gen) {
                        stopStreamTracks(stream)
                        if (activeStreamRef.current === stream) {
                            activeStreamRef.current = null
                        }
                        videoRef.current?.let { v ->
                            try {
                                if (v.asDynamic().srcObject === stream) {
                                    v.asDynamic().srcObject = null
                                }
                            } catch (_: Throwable) {
                            }
                        }
                    } else {
                        stopCamera()
                    }
                    return@launch
                }
                try {
                    val devices = mediaDevices.enumerateDevices().unsafeCast<Promise<Array<dynamic>>>().await()
                    val videoOpts = mutableListOf<CameraDeviceOption>()
                    for (d in devices) {
                        if (d?.kind == "videoinput") {
                            val id = (d.deviceId as? String).orEmpty()
                            val label = (d.label as? String)?.takeIf { it.isNotBlank() }
                                ?: "Camera ${videoOpts.size + 1}"
                            if (id.isNotEmpty()) {
                                videoOpts.add(CameraDeviceOption(id, label))
                            }
                        }
                    }
                    if (disposedRef.current != true && cameraWantedRef.current == true && cameraGenRef.current == gen) {
                        cameras = videoOpts
                        if (requestedDeviceId.isNullOrBlank()) {
                            val activeTrackDeviceId = try {
                                val tracks = stream.asDynamic().getVideoTracks().unsafeCast<Array<dynamic>>()
                                tracks.firstOrNull()?.getSettings()?.deviceId as? String
                            } catch (_: Throwable) {
                                null
                            }
                            selectedCameraId = activeTrackDeviceId ?: videoOpts.firstOrNull()?.deviceId.orEmpty()
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                }

                val detector = createNativeQrBarcodeDetectorOrNull()
                if (disposedRef.current == true || cameraWantedRef.current != true || cameraGenRef.current != gen) {
                    if (cameraGenRef.current != gen) {
                        stopStreamTracks(stream)
                        if (activeStreamRef.current === stream) {
                            activeStreamRef.current = null
                        }
                        videoRef.current?.let { v ->
                            try {
                                if (v.asDynamic().srcObject === stream) {
                                    v.asDynamic().srcObject = null
                                }
                            } catch (_: Throwable) {
                            }
                        }
                    } else {
                        stopCamera()
                    }
                    return@launch
                }
                nativeDetectorRef.current = detector
                scannerEngineLabel = if (detector != null) "BarcodeDetector" else "jsQR"
                cameraActive = true

                val canvas = offscreenCanvasRef.current
                    ?: (document.createElement("canvas") as org.w3c.dom.HTMLCanvasElement).also {
                        offscreenCanvasRef.current = it
                    }

                scanTimerRef.current = window.setInterval(
                    handler = {
                        if (disposedRef.current == true ||
                            cameraWantedRef.current != true ||
                            cameraGenRef.current != gen ||
                            scanningFrameRef.current == true
                        ) {
                            return@setInterval
                        }
                        val vEl = videoRef.current ?: return@setInterval
                        val vd = vEl.asDynamic()
                        val vw = (vd.videoWidth as? Number)?.toInt() ?: 0
                        val vh = (vd.videoHeight as? Number)?.toInt() ?: 0
                        val ready = (vd.readyState as? Number)?.toInt() ?: 0
                        if (vw <= 0 || vh <= 0 || ready < 2) {
                            return@setInterval
                        }
                        scanningFrameRef.current = true
                        mainScope.launch {
                            try {
                                val detected = detectQrOnElement(
                                    source = vEl,
                                    sourceWidth = vw,
                                    sourceHeight = vh,
                                    canvas = canvas,
                                    nativeDetector = nativeDetectorRef.current,
                                    maxCanvasEdge = 720,
                                    fallbackToJsQrWhenNativeEmpty = false,
                                )
                                if (detected != null &&
                                    cameraWantedRef.current == true &&
                                    cameraGenRef.current == gen &&
                                    disposedRef.current != true
                                ) {
                                    handleDetectedQrString(detected, fromLiveCamera = true)
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Error) {
                                throw e
                            } catch (_: Throwable) {
                            } finally {
                                scanningFrameRef.current = false
                            }
                        }
                    },
                    timeout = 150,
                )
            } catch (e: CancellationException) {
                if (stream != null && activeStreamRef.current !== stream) {
                    stopStreamTracks(stream)
                }
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                if (disposedRef.current != true && cameraGenRef.current == gen) {
                    cameraWantedRef.current = false
                    cameraActive = false
                    scannerEngineLabel = "Unavailable"
                    val msg = e.message ?: e.toString()
                    cameraError = "Could not access camera: $msg"
                }
            } finally {
                if (cameraJobRef.current === coroutineContext[Job]) {
                    cameraJobRef.current = null
                }
            }
        }
    }

    useEffectWithCleanup(props.isOpen) {
        if (props.isOpen) {
            disposedRef.current = false
            phase = ProximityBleDeviceQrPhase.SCANNING
            parsedEngagement = null
            manualQrInput = ""
            errorMessage = ""
            scanHint = ""
            cameraError = ""
            cameraActive = false
            cameras = emptyList()
            selectedCameraId = ""
            modalTab = "connect"
            copiedUri = false
            copiedEngHex = false
            transportStats = null
            isDecodingImage = false

            if (isWebcamAvailable()) {
                startCamera()
            } else {
                scannerEngineLabel = "Unavailable"
                cameraError = "Webcam unavailable; upload a QR image or paste an mdoc: Device QR URI below."
            }

            onCleanup {
                disposedRef.current = true
                stopCamera()
                teardownActiveSession()
            }
        } else {
            disposedRef.current = true
            parsedEngagement = null
            stopCamera()
            teardownActiveSession()
        }
    }

    useEffect(cameraActive, parsedEngagement, props.isOpen) {
        val videoEl = videoRef.current
        val stream = activeStreamRef.current
        if (props.isOpen && parsedEngagement == null && videoEl != null && stream != null) {
            val vd = videoEl.asDynamic()
            if (vd.srcObject !== stream) {
                vd.srcObject = stream
                try {
                    vd.play()
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun startBluetoothConnect() {
        val parsed = parsedEngagement ?: return
        parsed.unsupportedReason?.let { reason ->
            errorMessage = reason
            phase = ProximityBleDeviceQrPhase.FAILED
            return
        }
        val gattPeripheral = parsed.gattPeripheral ?: run {
            errorMessage = "DeviceEngagement does not advertise a BLE GattPeripheral service UUID."
            phase = ProximityBleDeviceQrPhase.FAILED
            return
        }

        stopCamera()
        teardownActiveSession()
        errorMessage = ""
        transportStats = null
        phase = ProximityBleDeviceQrPhase.CONNECTING

        var transportRef: MdocTransport? = null
        // Must start UNDISPATCHED so transport.open() invokes navigator.bluetooth.requestDevice()
        // synchronously inside the click user-activation gesture BEFORE any suspend calls.
        val job = mainScope.launch(start = CoroutineStart.UNDISPATCHED) {
            var eReaderKey: EcPrivateKey? = null
            var sessionEncryption: SessionEncryption? = null
            var docEncryptionKeys: Map<Int, EcPrivateKey> = emptyMap()
            try {
                val transport = WebMdocTransportFactory(maxWriteSize = props.bleMaxWriteSize).createTransport(
                    connectionMethod = gattPeripheral,
                    role = MdocRole.MDOC_READER,
                    options = MdocTransportOptions(
                        bleUseL2CAP = false,
                        bleUsePeripheralAddress = false,
                    ),
                )
                transportRef = transport
                activeTransportRef.current = transport

                transport.open(eSenderKeyBytes = parsed.deviceEngagement.eDeviceKeyBytes)
                transportStats = transport.stats

                phase = ProximityBleDeviceQrPhase.SENDING_REQUEST
                val createdEReaderKey = Crypto.createEcPrivateKey(parsed.deviceEngagement.eDeviceKey.curve)
                eReaderKey = createdEReaderKey
                val encodedEReaderKey = Cbor.encode(createdEReaderKey.publicKey.toCoseKey().toDataItem())
                val sessionTranscript = buildCborArray {
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(parsed.encodedDeviceEngagement)))
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedEReaderKey)))
                    add(Simple.NULL)
                }
                val encodedTranscript = Cbor.encode(sessionTranscript)
                val rawTranscriptHex = encodedTranscript.toHex()

                val built = buildSignedDeviceRequest(
                    config = props.config,
                    sessionTranscript = sessionTranscript,
                    allZkSpecs = props.allZkSpecs,
                    resolveSigningKey = props.resolveSigningKey,
                )
                docEncryptionKeys = built.docEncryptionPrivateKeys
                val encodedDevReq = Cbor.encode(built.deviceRequest.toDataItem())
                val rawRequestHex = encodedDevReq.toHex()

                val se = SessionEncryption(
                    role = MdocRole.MDOC_READER,
                    eSelfKey = createdEReaderKey,
                    remotePublicKey = parsed.deviceEngagement.eDeviceKey,
                    encodedSessionTranscript = encodedTranscript.toByteArray(),
                )
                sessionEncryption = se
                // Device QR keeps default sendSessionEstablishment = true so eReaderKey is sent.
                val encryptedReq = se.encryptMessage(
                    messagePlaintext = encodedDevReq.toByteArray(),
                    statusCode = null,
                )
                transport.sendMessage(encryptedReq)
                transportStats = transport.stats

                props.onConsumeBuiltInKeys()

                phase = ProximityBleDeviceQrPhase.WAITING_RESPONSE
                val encryptedResp = transport.waitForMessage()
                transportStats = transport.stats
                if (encryptedResp.isEmpty()) {
                    try {
                        transport.close()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (_: Throwable) {
                    }
                    activeTransportRef.current = null
                    if (disposedRef.current == true) return@launch
                    props.onResult(
                        VerifierResponseResult(
                            transport = VerifierTransport.PROXIMITY_BLE_DEVICE_QR,
                            timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                            title = props.config.title,
                            deviceResponse = null,
                            deviceRequest = built.deviceRequest,
                            sessionTranscript = sessionTranscript,
                            docEncryptionKeys = emptyMap(),
                            verificationError = "",
                            verificationStatus = "failed",
                            zkpUnverified = false,
                            decryptedEncryptedBlocks = emptyList(),
                            transportError = "Wallet closed BLE session before sending DeviceResponse",
                            rawRequestHex = rawRequestHex,
                            rawResponseHex = "",
                            rawSessionTranscriptHex = rawTranscriptHex,
                            rawEncryptionInfoHex = "",
                            rawW3cJson = "",
                            readerEngagementUri = parsed.qrUri,
                        )
                    )
                    return@launch
                }

                // Best-effort transport-specific BLE termination (0x02 on State characteristic).
                try {
                    transport.sendMessage(byteArrayOf())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                }
                transportStats = transport.stats
                try {
                    transport.close()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                }
                activeTransportRef.current = null

                phase = ProximityBleDeviceQrPhase.VERIFYING
                val (decryptedRespBytes, sessionStatus) = se.decryptMessage(encryptedResp)
                if (decryptedRespBytes == null) {
                    if (disposedRef.current == true) return@launch
                    props.onResult(
                        VerifierResponseResult(
                            transport = VerifierTransport.PROXIMITY_BLE_DEVICE_QR,
                            timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                            title = props.config.title,
                            deviceResponse = null,
                            deviceRequest = built.deviceRequest,
                            sessionTranscript = sessionTranscript,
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
                            readerEngagementUri = parsed.qrUri,
                        )
                    )
                    return@launch
                }

                val decodedDevResp = DeviceResponse.fromDataItem(Cbor.decode(ByteString(decryptedRespBytes)))
                val evaluated = evaluateDeviceResponseVerification(
                    devResp = decodedDevResp,
                    sessionTranscript = sessionTranscript,
                    eReaderKey = AsymmetricKey.anonymous(
                        createdEReaderKey,
                        createdEReaderKey.curve.defaultKeyAgreementAlgorithm,
                    ),
                    deviceRequest = built.deviceRequest,
                    documentTypeRepository = props.docTypeRepo,
                    docEncryptionPrivateKeys = docEncryptionKeys,
                    trustManager = props.runtime?.trustManager,
                    trustEntriesCount = props.trustEntriesCount,
                )

                if (disposedRef.current == true) return@launch
                props.onResult(
                    VerifierResponseResult(
                        transport = VerifierTransport.PROXIMITY_BLE_DEVICE_QR,
                        timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                        title = props.config.title,
                        deviceResponse = decodedDevResp,
                        deviceRequest = built.deviceRequest,
                        sessionTranscript = sessionTranscript,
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
                        readerEngagementUri = parsed.qrUri,
                    )
                )
            } catch (e: CancellationException) {
                withContext(NonCancellable) {
                    try {
                        transportRef?.close()
                    } catch (closeErr: Error) {
                        throw closeErr
                    } catch (_: Throwable) {
                    }
                }
                if (activeTransportRef.current === transportRef) {
                    activeTransportRef.current = null
                }
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                withContext(NonCancellable) {
                    try {
                        transportRef?.close()
                    } catch (closeErr: Error) {
                        throw closeErr
                    } catch (_: Throwable) {
                    }
                }
                activeTransportRef.current = null
                val rootMsg = generateSequence<Throwable>(e) { it.cause }
                    .mapNotNull { it.message?.takeIf { msg -> msg.isNotBlank() } }
                    .lastOrNull()
                    ?: e.toString()
                errorMessage = rootMsg
                phase = ProximityBleDeviceQrPhase.FAILED
            } finally {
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
                        eReaderKey?.close()
                    }
                } catch (_: Throwable) {
                }
                if (activeJobRef.current === coroutineContext[Job]) {
                    activeJobRef.current = null
                }
            }
        }
        activeJobRef.current = job
    }

    if (!props.isOpen) return@FC

    val btAvailable = isWebBluetoothAvailable()
    val webcamAvailable = isWebcamAvailable()
    val currentParsed = parsedEngagement
    val isConnectingOrActive = phase in setOf(
        ProximityBleDeviceQrPhase.CONNECTING,
        ProximityBleDeviceQrPhase.SENDING_REQUEST,
        ProximityBleDeviceQrPhase.WAITING_RESPONSE,
        ProximityBleDeviceQrPhase.VERIFYING,
    )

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
        }
        onClick = {
            stopCamera()
            teardownActiveSession()
            props.onCancelled()
            props.onClose()
        }

        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 16.px
                padding = 24.px
                width = 600.px
                maxWidth = 94.pct
                maxHeightDvh(92)
                overflowY = "auto".unsafeCast<Overflow>()
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.65)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 14.px
                    maxWidth = 96.pct
                    borderRadius = 12.px
                }
            }
            onClick = { it.stopPropagation() }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 8.px
                }
                h3 {
                    css { fontSize = 18.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"ISO 18013-5 Proximity BLE (Device QR)"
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
                        stopCamera()
                        teardownActiveSession()
                        props.onCancelled()
                        props.onClose()
                    }
                    +"✕"
                }
            }

            p {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                +"1. Present a wallet Device QR code to the webcam (or upload an image / paste an mdoc: URI). "
                +"2. Click Connect via Bluetooth to choose the wallet in Chrome's GATT picker."
            }

            if (currentParsed == null) {
                // Scanner Panel
                div {
                    css {
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 12.px
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 12.px
                        padding = 16.px
                    }

                    // Webcam Viewfinder Container
                    div {
                        css {
                            position = Position.relative
                            width = 100.pct
                            height = 240.px
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(if (cameraActive) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                            borderRadius = 10.px
                            overflow = "hidden".unsafeCast<Overflow>()
                            display = Display.flex
                            alignItems = AlignItems.center
                            justifyContent = JustifyContent.center
                        }
                        video {
                            ref = videoRef
                            autoPlay = true
                            playsInline = true
                            muted = true
                            css {
                                width = 100.pct
                                height = 100.pct
                                objectFit = ObjectFit.cover
                                display = if (cameraActive) Display.block else None.none
                            }
                        }

                        // Scanner Engine Badge
                        span {
                            css {
                                position = Position.absolute
                                top = 8.px
                                right = 8.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                                fontFamily = FontFamily.monospace
                                padding = Padding(3.px, 8.px)
                                borderRadius = 6.px
                                backgroundColor = Color("rgba(15, 23, 42, 0.85)")
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                color = Color(if (cameraActive) VerifierColors.EMERALD_400 else VerifierColors.SLATE_400)
                            }
                            +"Engine: $scannerEngineLabel"
                        }

                        if (!cameraActive) {
                            div {
                                css {
                                    padding = 16.px
                                    textAlign = TextAlign.center
                                    color = Color(VerifierColors.SLATE_400)
                                    fontSize = 12.px
                                }
                                +when {
                                    !webcamAvailable -> "Webcam scanner unavailable in this browser."
                                    cameraError.isNotEmpty() -> cameraError
                                    else -> "Camera paused — click Start Camera or use image upload / paste below."
                                }
                            }
                        }
                    }

                    // Camera Controls Row
                    div {
                        css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center; justifyContent = JustifyContent.spaceBetween }
                        div {
                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                            button {
                                css {
                                    padding = Padding(7.px, 12.px)
                                    borderRadius = 8.px
                                    border = None.none
                                    background = Color(if (cameraActive) "#7f1d1d" else VerifierColors.BLUE_600)
                                    color = Color("#ffffff")
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = if (webcamAvailable) Cursor.pointer else Cursor.notAllowed
                                }
                                disabled = !webcamAvailable
                                onClick = {
                                    if (cameraActive) stopCamera() else startCamera()
                                }
                                +if (cameraActive) "⏹ Stop Camera" else "📷 Start Camera"
                            }

                            if (cameras.size > 1) {
                                select {
                                    css {
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 11.px
                                        padding = Padding(5.px, 8.px)
                                        width = 220.px
                                        minWidth = 0.px
                                        maxWidth = 100.pct
                                    }
                                    value = selectedCameraId
                                    onChange = { ev ->
                                        val nextId = ev.target.value
                                        selectedCameraId = nextId
                                        startCamera(nextId)
                                    }
                                    cameras.forEach { cam ->
                                        option {
                                            value = cam.deviceId
                                            +cam.label
                                        }
                                    }
                                }
                            }
                        }

                        label {
                            css {
                                padding = Padding(7.px, 12.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_900)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            +if (isDecodingImage) "⏳ Decoding Image..." else "🖼 Upload QR Image"
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = "image/*"
                                css { display = None.none }
                                onChange = { ev ->
                                    val file = ev.target.files?.item(0)
                                    if (file != null) {
                                        imageJobRef.current?.cancel()
                                        isDecodingImage = true
                                        errorMessage = ""
                                        scanHint = ""
                                        imageJobRef.current = mainScope.launch {
                                            try {
                                                val decoded = decodeQrFromImageFile(file)
                                                if (disposedRef.current == true) return@launch
                                                if (decoded == null) {
                                                    errorMessage = "No QR code detected in the selected image."
                                                } else {
                                                    handleDetectedQrString(decoded, fromLiveCamera = false)
                                                }
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Error) {
                                                throw e
                                            } catch (e: Throwable) {
                                                if (disposedRef.current != true) {
                                                    errorMessage = e.message ?: e.toString()
                                                }
                                            } finally {
                                                if (disposedRef.current != true) {
                                                    isDecodingImage = false
                                                }
                                                if (imageJobRef.current === coroutineContext[Job]) {
                                                    imageJobRef.current = null
                                                }
                                            }
                                        }
                                    }
                                    ev.target.value = ""
                                }
                            }
                        }
                    }

                    if (scanHint.isNotEmpty()) {
                        div {
                            css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                            +scanHint
                        }
                    }

                    // Manual Paste Fallback
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                        span {
                            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                            +"Or Paste mdoc: Device QR URI / CBOR Hex"
                        }
                        textarea {
                            rows = 3
                            placeholder = "mdoc:... or DeviceEngagement CBOR hex"
                            value = manualQrInput
                            onChange = { manualQrInput = it.target.value }
                            css {
                                width = 100.pct
                                background = Color(VerifierColors.SLATE_950)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 8.px
                                padding = 8.px
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                                color = Color(VerifierColors.SLATE_100)
                                resize = Resize.vertical
                            }
                        }
                        div {
                            css { display = Display.flex; gap = 8.px; justifyContent = JustifyContent.flexEnd }
                            if (manualQrInput.isNotEmpty()) {
                                button {
                                    css {
                                        padding = Padding(6.px, 12.px)
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SLATE_300)
                                        fontSize = 11.px
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        manualQrInput = ""
                                        errorMessage = ""
                                    }
                                    +"Clear"
                                }
                            }
                            button {
                                css {
                                    padding = Padding(7.px, 14.px)
                                    borderRadius = 8.px
                                    border = None.none
                                    background = Color(if (manualQrInput.isNotBlank()) VerifierColors.BLUE_600 else VerifierColors.SLATE_700)
                                    color = Color("#ffffff")
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = if (manualQrInput.isNotBlank()) Cursor.pointer else Cursor.notAllowed
                                }
                                disabled = manualQrInput.isBlank()
                                onClick = {
                                    handleDetectedQrString(manualQrInput, fromLiveCamera = false)
                                }
                                +"Decode DeviceEngagement"
                            }
                        }
                    }
                }
            } else {
                // Parsed DeviceEngagement Panel
                div {
                    css {
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 12.px
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 12.px
                        padding = 16.px
                    }

                    // Modal Tabs: Scanned QR & BLE Connect vs DeviceEngagement CBOR
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        div {
                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                            listOf("connect" to "Scanned QR & BLE Connect", "cbor" to "DeviceEngagement CBOR").forEach { (tid, labelText) ->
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

                        div {
                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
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
                                +sessionEncryptionShortLabel(currentParsed.deviceEngagement.eDeviceKey.curve)
                            }
                            span {
                                css {
                                    fontSize = 11.px
                                    fontFamily = FontFamily.monospace
                                    color = Color(if (currentParsed.gattPeripheral != null) VerifierColors.SKY_400 else VerifierColors.AMBER_400)
                                    background = Color(VerifierColors.SLATE_900)
                                    padding = Padding(4.px, 8.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                }
                                +if (currentParsed.gattPeripheral?.uuid != null) {
                                    "UUID: ${currentParsed.gattPeripheral.uuid.toString().lowercase().take(13)}…"
                                } else {
                                    "No GattPeripheral"
                                }
                            }
                        }
                    }

                    if (modalTab == "connect") {
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 8.px
                                padding = 12.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 6.px
                                fontSize = 12.px
                            }
                            deviceEngagementSummaryRow("Version", currentParsed.deviceEngagement.version)
                            deviceEngagementSummaryRow(
                                "Session Encryption",
                                "${sessionEncryptionShortLabel(currentParsed.deviceEngagement.eDeviceKey.curve)} (from wallet eDeviceKey)",
                            )
                            deviceEngagementSummaryRow(
                                "BLE GattPeripheral UUID",
                                currentParsed.gattPeripheral?.uuid?.toString()?.lowercase() ?: "None",
                            )
                            currentParsed.gattPeripheral?.peripheralAddress?.let { addr ->
                                deviceEngagementSummaryRow("BLE Peripheral Address", addr.toString())
                            }
                            deviceEngagementSummaryRow(
                                "Connection Methods",
                                currentParsed.deviceEngagement.connectionMethods
                                    .joinToString(", ") { it.toString() }
                                    .ifEmpty { "None" },
                            )
                            if (currentParsed.deviceEngagement.capabilities.isNotEmpty()) {
                                deviceEngagementSummaryRow(
                                    "Capabilities",
                                    currentParsed.deviceEngagement.capabilities.entries
                                        .joinToString(", ") { (k, v) -> "${k.name}=$v" },
                                )
                            }
                        }

                        currentParsed.unsupportedReason?.let { reason ->
                            div {
                                css {
                                    background = Color("#451a03")
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                                    borderRadius = 8.px
                                    padding = 10.px
                                    fontSize = 12.px
                                    color = Color(VerifierColors.AMBER_400)
                                }
                                +reason
                            }
                        }

                        div {
                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.center }
                            button {
                                css {
                                    padding = Padding(10.px, 18.px)
                                    borderRadius = 8.px
                                    border = None.none
                                    background = Color(
                                        if (btAvailable && currentParsed.gattPeripheral != null && currentParsed.unsupportedReason == null && !isConnectingOrActive) {
                                            VerifierColors.EMERALD_600
                                        } else {
                                            VerifierColors.SLATE_700
                                        }
                                    )
                                    color = Color("#ffffff")
                                    fontSize = 13.px
                                    fontWeight = FontWeight.bold
                                    cursor = if (btAvailable && currentParsed.gattPeripheral != null && currentParsed.unsupportedReason == null && !isConnectingOrActive) {
                                        Cursor.pointer
                                    } else {
                                        Cursor.notAllowed
                                    }
                                }
                                disabled = !btAvailable || currentParsed.gattPeripheral == null || currentParsed.unsupportedReason != null || isConnectingOrActive
                                onClick = { startBluetoothConnect() }
                                +when {
                                    !btAvailable -> "Web Bluetooth Unavailable"
                                    phase == ProximityBleDeviceQrPhase.FAILED -> "🔄 Retry Bluetooth Connect"
                                    isConnectingOrActive -> "⏳ Connecting / Transferring..."
                                    else -> "📡 Connect via Bluetooth"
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
                                    cursor = if (!isConnectingOrActive) Cursor.pointer else Cursor.notAllowed
                                }
                                disabled = isConnectingOrActive
                                onClick = {
                                    parsedEngagement = null
                                    errorMessage = ""
                                    scanHint = ""
                                    transportStats = null
                                    phase = ProximityBleDeviceQrPhase.SCANNING
                                    if (isWebcamAvailable()) {
                                        startCamera()
                                    }
                                }
                                +"📷 Scan Different QR"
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
                                    window.navigator.clipboard.writeText(currentParsed.qrUri)
                                    copiedUri = true
                                }
                                +if (copiedUri) "✓ Copied QR URI" else "Copy mdoc: URI"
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
                                maxHeight = 58.px
                                overflowY = "auto".unsafeCast<Overflow>()
                            }
                            +currentParsed.qrUri
                        }
                    } else {
                        CborDiagnosticViewer {
                            diagText = Cdn.encode(currentParsed.deviceEngagementItem, CdnGeneratorOptions.Pretty)
                            maxHeight = 230.px
                        }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                            span {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                +"Encoded Size: ${currentParsed.encodedDeviceEngagement.size} bytes • GATT write chunk: ${props.bleMaxWriteSize} B"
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
                                        onClick = { openParser("/cbor#${currentParsed.deviceEngagementHex}") }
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
                                    onClick = {
                                        window.navigator.clipboard.writeText(currentParsed.deviceEngagementHex)
                                        copiedEngHex = true
                                    }
                                    +if (copiedEngHex) "✓ Copied Hex" else "Copy CBOR Hex"
                                }
                            }
                        }
                        textarea {
                            readOnly = true
                            value = currentParsed.deviceEngagementHex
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

            // Live BLE Step Progress Tracker
            div {
                css {
                    background = Color(VerifierColors.SLATE_800)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 10.px
                    padding = 12.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                val steps = listOf(
                    1 to "1. Scan wallet Device QR (webcam, image, or paste URI)",
                    2 to "2. Decode DeviceEngagement & select GattPeripheral",
                    3 to "3. Pair & open Web Bluetooth GATT connection",
                    4 to "4. Encrypt & send DeviceRequest",
                    5 to "5. Receive wallet DeviceResponse",
                    6 to "6. Decrypt & verify DeviceResponse locally",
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
                transportStats?.let { st ->
                    div {
                        css {
                            marginTop = 4.px
                            fontSize = 11.px
                            fontFamily = FontFamily.monospace
                            color = Color(VerifierColors.SLATE_300)
                        }
                        +"Sent: ${st.bytesSent} B (${st.bleNumChunksSent ?: 0} chunks) • Recv: ${st.bytesReceived} B (${st.bleNumChunksReceived ?: 0} chunks)"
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
                    +(if (currentParsed != null) "Web Bluetooth Error: $errorMessage" else errorMessage)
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
                        stopCamera()
                        teardownActiveSession()
                        props.onCancelled()
                        props.onClose()
                    }
                    +if (phase == ProximityBleDeviceQrPhase.FAILED) "Close" else "Cancel Request"
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.deviceEngagementSummaryRow(k: String, v: String) {
    div {
        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; gap = 12.px }
        span { css { color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold; flexShrink = number(0.0) }; +k }
        span {
            css {
                color = Color(VerifierColors.SLATE_100)
                fontFamily = FontFamily.monospace
                wordBreak = WordBreak.breakAll
                textAlign = TextAlign.right
            }
            +v
        }
    }
}
