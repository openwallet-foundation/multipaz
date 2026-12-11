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
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.tools.frontend.mainScope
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
import react.useEffect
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
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import kotlin.time.Clock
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

private enum class AnnexAPhase(val stepIndex: Int, val label: String) {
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
    var copiedUri by useState(false)
    var modalTab by useState("qr") // "qr" | "cbor"
    var liveReaderEngagement by useState<DataItem?>(null)
    var liveReaderEngagementHex by useState("")
    var copiedEngHex by useState(false)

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
        var activeSessionId = ""
        var activeBrowserToken = ""
        var completed = false

        phase = AnnexAPhase.INITIALIZING
        launchUri = ""
        sessionIdState = ""
        expiresAtEpochSeconds = 0L
        remainingSeconds = 0L
        errorMessage = ""
        copiedUri = false
        modalTab = "qr"
        liveReaderEngagement = null
        liveReaderEngagementHex = ""
        copiedEngHex = false

        var eReaderKeyRef: EcPrivateKey? = null
        var sessionEncryption: SessionEncryption? = null
        var docEncryptionKeys: Map<Int, EcPrivateKey> = emptyMap()
        val workerJob: Job = mainScope.launch {
            try {
                val cleanScheme = validateAnnexAScheme(props.scheme)
                    ?: throw IllegalArgumentException(
                        "Unsupported Annex A URI scheme '${props.scheme}'. Only custom mdoc schemes are allowed."
                    )

                // 1. Create ephemeral session key on selected curve for ReaderEngagement & SessionEncryption
                val eReaderKey = Crypto.createEcPrivateKey(props.sessionEncryptionCurve)
                eReaderKeyRef = eReaderKey

                // 2. Create backend relay session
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
                if (cancelled) {
                    withContext(NonCancellable) {
                        deleteSessionBestEffort(sessionId, browserToken)
                    }
                    return@launch
                }

                activeSessionId = sessionId
                activeBrowserToken = browserToken
                sessionIdState = sessionId
                expiresAtEpochSeconds = expSec

                // 3. Build ReaderEngagement pointing at the public wallet endpoint for this relay session
                val walletRelayUrl = "${window.location.origin}/api/annex-a/s/$sessionId"
                val readerEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
                    addConnectionMethod(MdocConnectionMethod.Http(uri = walletRelayUrl))
                }
                val reItem = readerEngagement.toDataItem()
                val encodedReaderEngagement = Cbor.encode(reItem)
                val computedUri = "$cleanScheme://${encodedReaderEngagement.toBase64Url()}"
                liveReaderEngagement = reItem
                liveReaderEngagementHex = encodedReaderEngagement.toHex()
                launchUri = computedUri
                phase = AnnexAPhase.WAITING_ENGAGEMENT

                // 4. Long-poll relay until step 1 and step 2 arrive
                var activeTranscript: DataItem? = null
                var builtDeviceRequest: DeviceRequest? = null
                var rawRequestHex = ""
                var rawTranscriptHex = ""

                while (!cancelled) {
                    val pollHeaders = Headers().apply {
                        append("Authorization", "Bearer $browserToken")
                    }
                    val pollInit = js("({})").unsafeCast<RequestInit>()
                    pollInit.method = "GET"
                    pollInit.headers = pollHeaders

                    val pollResp = window.fetch("/api/annex-a/sessions/$sessionId/poll", pollInit).await()
                    if (cancelled) break

                    val statusCode = pollResp.status.toInt()
                    if (statusCode == 204) {
                        delay(150.milliseconds)
                        continue
                    }
                    val pollBody = pollResp.text().await()
                    if (!pollResp.ok) {
                        val err = try {
                            Json.parseToJsonElement(pollBody).jsonObject["error"]?.jsonPrimitive?.content
                        } catch (_: Throwable) {
                            null
                        }
                        throw IllegalStateException(err ?: "Relay poll error (HTTP $statusCode)")
                    }

                    val pollJson = Json.parseToJsonElement(pollBody).jsonObject
                    val stepNum = pollJson["step"]?.jsonPrimitive?.intOrNull ?: 0
                    val payloadB64 = pollJson["payloadBase64Url"]?.jsonPrimitive?.content ?: ""

                    if (stepNum == 1) {
                        if (sessionEncryption != null) {
                            throw IllegalStateException("Duplicate step 1 message")
                        }
                        phase = AnnexAPhase.SENDING_REQUEST
                        val rawWalletStep1 = payloadB64.fromBase64Url()
                        val devEngagementBytes = SessionEncryption.getDeviceEngagementBytes(rawWalletStep1)
                        val decodedDevEng = DeviceEngagement.fromDataItem(Cbor.decode(devEngagementBytes))
                        check(decodedDevEng.eDeviceKey.curve == eReaderKey.curve) {
                            "Holder EDeviceKey curve ${decodedDevEng.eDeviceKey.curve} does not match " +
                                "EReaderKey curve ${eReaderKey.curve}"
                        }

                        val transcript = buildCborArray {
                            add(Tagged(Tagged.ENCODED_CBOR, Bstr(devEngagementBytes)))
                            add(Cbor.decode(readerEngagement.eReaderKeyBytes!!.toByteArray()))
                            add(ReaderEngagement.computeHandover(encodedReaderEngagement))
                        }
                        val encodedTranscript = Cbor.encode(transcript)
                        val se = SessionEncryption(
                            role = MdocRole.MDOC_READER,
                            eSelfKey = eReaderKey,
                            remotePublicKey = decodedDevEng.eDeviceKey,
                            encodedSessionTranscript = encodedTranscript,
                        ).apply {
                            setSendSessionEstablishment(false)
                        }
                        sessionEncryption = se

                        val built = buildSignedDeviceRequest(
                            config = props.config,
                            sessionTranscript = transcript,
                            allZkSpecs = props.allZkSpecs,
                            resolveSigningKey = props.resolveSigningKey,
                        )
                        docEncryptionKeys = built.docEncryptionPrivateKeys
                        val devReqBytes = Cbor.encode(built.deviceRequest.toDataItem())
                        val encryptedReq = se.encryptMessage(messagePlaintext = devReqBytes, statusCode = null)

                        val replyBody = Json.encodeToString(
                            JsonObject.serializer(),
                            buildJsonObject {
                                put("step", 1)
                                put("payloadBase64Url", encryptedReq.toBase64Url())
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

                        // Built-in CertifiedKey usage is committed only when a real request leaves the browser.
                        props.onConsumeBuiltInKeys()

                        activeTranscript = transcript
                        builtDeviceRequest = built.deviceRequest
                        rawRequestHex = devReqBytes.toHex()
                        rawTranscriptHex = encodedTranscript.toHex()
                        phase = AnnexAPhase.WAITING_RESPONSE
                    } else if (stepNum == 2) {
                        phase = AnnexAPhase.VERIFYING
                        val se = sessionEncryption
                            ?: throw IllegalStateException("Received step 2 response before step 1 engagement completed")
                        val transcript = activeTranscript
                            ?: throw IllegalStateException("Missing SessionTranscript")

                        val (decryptedRespBytes, sessionStatus) = se.decryptMessage(payloadB64.fromBase64Url())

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
                                    put("payloadBase64Url", termMsg.toBase64Url())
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
                            if (cancelled) break
                            completed = true
                            props.onResult(
                                VerifierResponseResult(
                                    transport = VerifierTransport.ANNEX_A,
                                    timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                                    title = props.config.title,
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

                        val decodedDevResp = DeviceResponse.fromDataItem(Cbor.decode(decryptedRespBytes))
                        val evaluated = evaluateDeviceResponseVerification(
                            devResp = decodedDevResp,
                            sessionTranscript = transcript,
                            eReaderKey = AsymmetricKey.anonymous(
                                eReaderKey,
                                eReaderKey.curve.defaultKeyAgreementAlgorithm,
                            ),
                            deviceRequest = builtDeviceRequest,
                            documentTypeRepository = props.docTypeRepo,
                            docEncryptionPrivateKeys = docEncryptionKeys,
                            trustManager = props.runtime?.trustManager,
                            trustEntriesCount = props.trustEntriesCount,
                        )

                        if (cancelled) break
                        completed = true
                        props.onResult(
                            VerifierResponseResult(
                                transport = VerifierTransport.ANNEX_A,
                                timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                                title = props.config.title,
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
                                rawResponseHex = decryptedRespBytes.toHex(),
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
                if (!cancelled) {
                    errorMessage = e.message ?: e.toString()
                    phase = AnnexAPhase.FAILED
                }
            } finally {
                docEncryptionKeys.values.forEach { key ->
                    try {
                        key.close()
                    } catch (_: Throwable) {
                    }
                }
                try {
                    if (sessionEncryption != null) {
                        sessionEncryption?.close()
                    } else {
                        eReaderKeyRef?.close()
                    }
                } catch (_: Throwable) {
                }
            }
        }

        onCleanup {
            cancelled = true
            workerJob.cancel()
            if (!completed && activeSessionId.isNotEmpty() && activeBrowserToken.isNotEmpty()) {
                mainScope.launch {
                    deleteSessionBestEffort(activeSessionId, activeBrowserToken)
                }
            }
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
                maxHeight = 92.vh
                overflowY = "auto".unsafeCast<Overflow>()
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.65)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
            }
            onClick = { it.stopPropagation() }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                }
                h3 {
                    css { fontSize = 18.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"ISO 18013-7 Annex A Request"
                }
                button {
                    css {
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
                    }

                    // Modal Tabs: QR & Launch URI vs ReaderEngagement CBOR
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        div {
                            css { display = Display.flex; gap = 6.px }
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
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; alignItems = AlignItems.center; gap = 12.px }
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

                            div {
                                css { display = Display.flex; gap = 10.px; alignItems = AlignItems.center }
                                if (launchUri.isNotEmpty() && validateAnnexAScheme(props.scheme) != null) {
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
