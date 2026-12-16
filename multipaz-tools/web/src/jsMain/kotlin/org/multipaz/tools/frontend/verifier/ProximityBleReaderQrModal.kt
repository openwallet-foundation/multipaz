@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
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
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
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
import org.multipaz.util.UUID
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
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
import kotlin.time.Clock

external interface ProximityBleReaderQrModalProps : Props {
    var isOpen: Boolean
    var bleMaxWriteSize: Int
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

private enum class ProximityBlePhase(val stepIndex: Int, val label: String) {
    INITIALIZING(0, "Generating ephemeral key & BLE ReaderEngagement..."),
    READY(1, "1. Ready — scan QR code with wallet, then click Connect via Bluetooth"),
    CONNECTING(2, "2. Selecting & connecting to wallet over Web Bluetooth"),
    WAITING_ENGAGEMENT(3, "3. Waiting for wallet DeviceEngagement"),
    SENDING_REQUEST(4, "4. Signing & encrypting DeviceRequest"),
    WAITING_RESPONSE(5, "5. Waiting for wallet DeviceResponse"),
    VERIFYING(6, "6. Decrypting & verifying DeviceResponse locally"),
    FAILED(-1, "Session failed"),
}

private data class BleReaderSessionData(
    val serviceUuid: UUID,
    val eReaderKey: EcPrivateKey,
    val eReaderKeyBytes: ByteString,
    val readerEngagementItem: DataItem,
    val encodedReaderEngagement: ByteString,
    val readerEngagementHex: String,
    val qrUri: String,
)

val ProximityBleReaderQrModal: FC<ProximityBleReaderQrModalProps> = FC { props ->
    var phase by useState(ProximityBlePhase.INITIALIZING)
    var sessionData by useState<BleReaderSessionData?>(null)
    var errorMessage by useState("")
    var copiedUri by useState(false)
    var copiedEngHex by useState(false)
    var modalTab by useState("qr") // "qr" | "cbor"
    var transportStats by useState<MdocTransportStats?>(null)
    val activeJobRef = useRef<Job>(null)
    val initJobRef = useRef<Job>(null)
    val activeTransportRef = useRef<MdocTransport>(null)
    val sessionDataRef = useRef<BleReaderSessionData>(null)
    val disposedRef = useRef(false)
    val sessionGenRef = useRef(0)
    val sessionConsumedRef = useRef(false)

    fun teardownActiveSession() {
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

    suspend fun createNewBleReaderSession(): BleReaderSessionData {
        val eReaderKey = Crypto.createEcPrivateKey(props.sessionEncryptionCurve)
        val serviceUuid = UUID.randomUUID()
        val readerEngagement = buildReaderEngagement(
            eReaderKey = eReaderKey.publicKey,
            version = "1.1",
        ) {
            addConnectionMethod(
                MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid)
            )
        }
        val reItem = readerEngagement.toDataItem(MdocEngagementType.READER_QR)
        val encodedRe = Cbor.encode(reItem)
        val eReaderKeyBytes = requireNotNull(readerEngagement.eReaderKeyBytes) {
            "ReaderEngagement missing eReaderKeyBytes"
        }
        return BleReaderSessionData(
            serviceUuid = serviceUuid,
            eReaderKey = eReaderKey,
            eReaderKeyBytes = eReaderKeyBytes,
            readerEngagementItem = reItem,
            encodedReaderEngagement = encodedRe,
            readerEngagementHex = encodedRe.toHex(),
            qrUri = "${ReaderEngagement.QR_URI_PREFIX}${encodedRe.toByteArray().toBase64Url()}",
        )
    }

    fun regenerateReaderSession(notice: String = "") {
        initJobRef.current?.cancel()
        initJobRef.current = null
        val gen = (sessionGenRef.current ?: 0) + 1
        sessionGenRef.current = gen

        val prevSession = sessionDataRef.current
        val wasConsumed = sessionConsumedRef.current == true
        sessionConsumedRef.current = false
        sessionData = null
        sessionDataRef.current = null
        if (prevSession != null && !wasConsumed) {
            try {
                prevSession.eReaderKey.close()
            } catch (_: Throwable) {
            }
        }

        errorMessage = notice
        copiedUri = false
        copiedEngHex = false
        transportStats = null
        phase = ProximityBlePhase.INITIALIZING

        initJobRef.current = mainScope.launch {
            var created: BleReaderSessionData? = null
            try {
                created = createNewBleReaderSession()
                if (disposedRef.current == true || sessionGenRef.current != gen) {
                    try {
                        created.eReaderKey.close()
                    } catch (_: Throwable) {
                    }
                    return@launch
                }
                sessionDataRef.current = created
                sessionData = created
                phase = ProximityBlePhase.READY
            } catch (e: CancellationException) {
                try {
                    created?.eReaderKey?.close()
                } catch (_: Throwable) {
                }
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                if (disposedRef.current != true && sessionGenRef.current == gen) {
                    errorMessage = e.message ?: e.toString()
                    phase = ProximityBlePhase.FAILED
                }
            } finally {
                if (initJobRef.current === coroutineContext[Job]) {
                    initJobRef.current = null
                }
            }
        }
    }

    useEffectWithCleanup(props.isOpen, props.sessionEncryptionCurve) {
        if (props.isOpen) {
            disposedRef.current = false
            modalTab = "qr"
            regenerateReaderSession()

            onCleanup {
                disposedRef.current = true
                sessionGenRef.current = (sessionGenRef.current ?: 0) + 1
                initJobRef.current?.cancel()
                initJobRef.current = null
                teardownActiveSession()
                if (sessionConsumedRef.current != true) {
                    try {
                        sessionDataRef.current?.eReaderKey?.close()
                    } catch (_: Throwable) {
                    }
                }
                sessionDataRef.current = null
                sessionData = null
            }
        } else {
            disposedRef.current = true
            sessionGenRef.current = (sessionGenRef.current ?: 0) + 1
            initJobRef.current?.cancel()
            initJobRef.current = null
            teardownActiveSession()
            if (sessionConsumedRef.current != true) {
                try {
                    sessionDataRef.current?.eReaderKey?.close()
                } catch (_: Throwable) {
                }
            }
            sessionDataRef.current = null
            sessionData = null
        }
    }

    fun startBluetoothConnect() {
        val session = sessionDataRef.current ?: sessionData ?: return
        if (sessionConsumedRef.current == true) {
            regenerateReaderSession(
                "Previous Reader QR session key was already consumed. Scan the new QR code before connecting."
            )
            return
        }
        teardownActiveSession()
        errorMessage = ""
        transportStats = null
        phase = ProximityBlePhase.CONNECTING

        var transportRef: MdocTransport? = null
        // Must start UNDISPATCHED so transport.open() invokes navigator.bluetooth.requestDevice()
        // within the synchronous transient user-activation window of the click handler.
        val job = mainScope.launch(start = CoroutineStart.UNDISPATCHED) {
            var sessionEncryption: SessionEncryption? = null
            var docEncryptionKeys: Map<Int, EcPrivateKey> = emptyMap()
            var consumedThisSession = false
            var completed = false
            var failureNotice: String? = null
            try {
                val transport = WebMdocTransportFactory(maxWriteSize = props.bleMaxWriteSize).createTransport(
                    connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid = session.serviceUuid),
                    role = MdocRole.MDOC_READER,
                    options = MdocTransportOptions(bleUseL2CAP = false),
                )
                transportRef = transport
                activeTransportRef.current = transport

                transport.open(eSenderKeyBytes = session.eReaderKeyBytes)
                transportStats = transport.stats

                phase = ProximityBlePhase.WAITING_ENGAGEMENT
                val initialSessionMessage = transport.waitForMessage()
                transportStats = transport.stats
                if (initialSessionMessage.isEmpty()) {
                    throw IllegalStateException("Wallet terminated BLE connection before sending DeviceEngagement")
                }

                // Mark single-use eReaderKey + serviceUuid consumed as soon as DeviceEngagement is processed
                // so a retry can never reuse the same AES-GCM key/IV or engagement UUID.
                consumedThisSession = true
                sessionConsumedRef.current = true

                val encodedDeBytes = ByteString(SessionEncryption.getDeviceEngagementBytes(initialSessionMessage))
                val deviceEngagement = DeviceEngagement.fromDataItem(
                    dataItem = Cbor.decode(encodedDeBytes),
                    engagementType = MdocEngagementType.READER_QR,
                )
                check(deviceEngagement.eDeviceKey.curve == session.eReaderKey.curve) {
                    "Holder EDeviceKey curve ${deviceEngagement.eDeviceKey.curve} does not match " +
                        "EReaderKey curve ${session.eReaderKey.curve}"
                }

                phase = ProximityBlePhase.SENDING_REQUEST
                val handover = ReaderEngagement.computeHandover(session.encodedReaderEngagement.toByteArray())
                val encodedEReaderKey = Cbor.encode(session.eReaderKey.publicKey.toCoseKey().toDataItem())
                val sessionTranscript = buildCborArray {
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedDeBytes)))
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedEReaderKey)))
                    add(handover)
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
                    eSelfKey = session.eReaderKey,
                    remotePublicKey = deviceEngagement.eDeviceKey,
                    encodedSessionTranscript = encodedTranscript.toByteArray(),
                ).apply {
                    // ISO/IEC 18013-5 Second Edition Reader QR already conveyed EReaderKey in ReaderEngagement.
                    setSendSessionEstablishment(false)
                }
                sessionEncryption = se

                val encryptedReq = se.encryptMessage(
                    messagePlaintext = encodedDevReq.toByteArray(),
                    statusCode = null,
                )
                transport.sendMessage(encryptedReq)
                transportStats = transport.stats

                props.onConsumeBuiltInKeys()

                phase = ProximityBlePhase.WAITING_RESPONSE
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
                    completed = true
                    props.onResult(
                        VerifierResponseResult(
                            transport = VerifierTransport.PROXIMITY_BLE_READER_QR,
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
                            readerEngagementUri = session.qrUri,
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

                phase = ProximityBlePhase.VERIFYING
                val (decryptedRespBytes, sessionStatus) = se.decryptMessage(encryptedResp)
                if (decryptedRespBytes == null) {
                    if (disposedRef.current == true) return@launch
                    completed = true
                    props.onResult(
                        VerifierResponseResult(
                            transport = VerifierTransport.PROXIMITY_BLE_READER_QR,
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
                            readerEngagementUri = session.qrUri,
                        )
                    )
                    return@launch
                }

                val decodedDevResp = DeviceResponse.fromDataItem(Cbor.decode(ByteString(decryptedRespBytes)))
                val evaluated = evaluateDeviceResponseVerification(
                    devResp = decodedDevResp,
                    sessionTranscript = sessionTranscript,
                    eReaderKey = AsymmetricKey.anonymous(
                        session.eReaderKey,
                        session.eReaderKey.curve.defaultKeyAgreementAlgorithm,
                    ),
                    deviceRequest = built.deviceRequest,
                    documentTypeRepository = props.docTypeRepo,
                    docEncryptionPrivateKeys = docEncryptionKeys,
                    trustManager = props.runtime?.trustManager,
                    trustEntriesCount = props.trustEntriesCount,
                )

                if (disposedRef.current == true) return@launch
                completed = true
                props.onResult(
                    VerifierResponseResult(
                        transport = VerifierTransport.PROXIMITY_BLE_READER_QR,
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
                        rawResponseHex = decryptedRespBytes.toHex(),
                        rawSessionTranscriptHex = rawTranscriptHex,
                        rawEncryptionInfoHex = "",
                        rawW3cJson = "",
                        readerEngagementUri = session.qrUri,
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
                failureNotice = rootMsg
                errorMessage = rootMsg
                phase = ProximityBlePhase.FAILED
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
                    } else if (consumedThisSession) {
                        session.eReaderKey.close()
                    }
                } catch (_: Throwable) {
                }
                if (activeJobRef.current === coroutineContext[Job]) {
                    activeJobRef.current = null
                }
                if (consumedThisSession && !completed && disposedRef.current != true) {
                    val suffix = failureNotice?.let { " ($it)" } ?: ""
                    regenerateReaderSession(
                        "BLE session failed after wallet engagement$suffix. Generated a fresh single-use Reader QR — rescan before reconnecting."
                    )
                }
            }
        }
        activeJobRef.current = job
    }

    if (!props.isOpen) return@FC

    val btAvailable = isWebBluetoothAvailable()
    val currentSession = sessionData
    val isConnectingOrActive = phase in setOf(
        ProximityBlePhase.CONNECTING,
        ProximityBlePhase.WAITING_ENGAGEMENT,
        ProximityBlePhase.SENDING_REQUEST,
        ProximityBlePhase.WAITING_RESPONSE,
        ProximityBlePhase.VERIFYING,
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
                width = 580.px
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
                    +"ISO 18013-5 Proximity BLE (Reader QR)"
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
                        teardownActiveSession()
                        props.onCancelled()
                        props.onClose()
                    }
                    +"✕"
                }
            }

            p {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                +"1. Scan this Reader QR code in your wallet app so it starts advertising BLE peripheral server mode "
                +"(GattPeripheral). 2. Click Connect via Bluetooth to pick the wallet in Chrome's chooser."
            }

            if (currentSession != null) {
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

                    // Modal Tabs: QR & BLE Connect vs ReaderEngagement CBOR
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        div {
                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                            listOf("qr" to "QR & BLE Connect", "cbor" to "ReaderEngagement CBOR").forEach { (tid, labelText) ->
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
                                +sessionEncryptionShortLabel(currentSession.eReaderKey.curve)
                            }
                            span {
                                css {
                                    fontSize = 11.px
                                    fontFamily = FontFamily.monospace
                                    color = Color(VerifierColors.SKY_400)
                                    background = Color(VerifierColors.SLATE_900)
                                    padding = Padding(4.px, 8.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                }
                                +"UUID: ${currentSession.serviceUuid.toString().lowercase().take(13)}…"
                            }
                        }
                    }

                    if (modalTab == "qr") {
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; alignItems = AlignItems.center; gap = 12.px }
                            div {
                                css {
                                    background = Color("#ffffff")
                                    padding = 10.px
                                    borderRadius = 10.px
                                }
                                QrCodeSvg {
                                    content = currentSession.qrUri
                                    sizePx = 220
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
                                            if (btAvailable && !isConnectingOrActive) VerifierColors.EMERALD_600 else VerifierColors.SLATE_700
                                        )
                                        color = Color("#ffffff")
                                        fontSize = 13.px
                                        fontWeight = FontWeight.bold
                                        cursor = if (btAvailable && !isConnectingOrActive) Cursor.pointer else Cursor.notAllowed
                                    }
                                    disabled = !btAvailable || isConnectingOrActive
                                    onClick = { startBluetoothConnect() }
                                    +when {
                                        !btAvailable -> "Web Bluetooth Unavailable"
                                        phase == ProximityBlePhase.FAILED -> "🔄 Retry Bluetooth Connect"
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
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        window.navigator.clipboard.writeText(currentSession.qrUri)
                                        copiedUri = true
                                    }
                                    +if (copiedUri) "✓ Copied QR URI" else "Copy ${ReaderEngagement.QR_URI_PREFIX} URI"
                                }

                                button {
                                    css {
                                        padding = Padding(8.px, 12.px)
                                        borderRadius = 8.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SLATE_300)
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    disabled = isConnectingOrActive
                                    onClick = {
                                        teardownActiveSession()
                                        regenerateReaderSession()
                                    }
                                    +"✨ New QR"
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
                                +currentSession.qrUri
                            }
                        }
                    } else {
                        CborDiagnosticViewer {
                            diagText = Cdn.encode(currentSession.readerEngagementItem, CdnGeneratorOptions.Pretty)
                            maxHeight = 230.px
                        }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                            span {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                +"Encoded Size: ${currentSession.readerEngagementHex.length / 2} bytes • ${sessionEncryptionShortLabel(currentSession.eReaderKey.curve)} • GATT write chunk: ${props.bleMaxWriteSize} B"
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
                                        onClick = { openParser("/cbor#${currentSession.readerEngagementHex}") }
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
                                        window.navigator.clipboard.writeText(currentSession.readerEngagementHex)
                                        copiedEngHex = true
                                    }
                                    +if (copiedEngHex) "✓ Copied Hex" else "Copy CBOR Hex"
                                }
                            }
                        }
                        textarea {
                            readOnly = true
                            value = currentSession.readerEngagementHex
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
                    1 to "1. Scan Reader QR on wallet device",
                    2 to "2. Pair & open Web Bluetooth GATT connection",
                    3 to "3. Receive wallet DeviceEngagement",
                    4 to "4. Send encrypted DeviceRequest",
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
                    +"Web Bluetooth Error: $errorMessage"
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
                        teardownActiveSession()
                        props.onCancelled()
                        props.onClose()
                    }
                    +if (phase == ProximityBlePhase.FAILED) "Close" else "Cancel Request"
                }
            }
        }
    }
}
