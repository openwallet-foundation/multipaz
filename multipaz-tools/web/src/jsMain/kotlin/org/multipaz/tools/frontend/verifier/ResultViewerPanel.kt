@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.EncryptedDocumentsPlaintext
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.renderSdJwtDetails
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64
import org.multipaz.util.toHex
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.h4
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.table
import react.dom.html.ReactHTML.tbody
import react.dom.html.ReactHTML.td
import react.dom.html.ReactHTML.textarea
import react.dom.html.ReactHTML.th
import react.dom.html.ReactHTML.thead
import react.dom.html.ReactHTML.tr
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
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Resize
import web.cssom.TextAlign
import web.cssom.WordBreak
import web.cssom.pct
import web.cssom.px
import web.html.InputType
import kotlin.time.Clock
import kotlin.time.Instant

external interface ResultViewerPanelProps : Props {
    var result: VerifierResponseResult?
    var docTypeRepo: DocumentTypeRepository
    var runtime: VerifierRuntime?
    var trustEntriesVersion: Int
    var hasTrustedIssuers: Boolean
    var onOpenTrustedIssuers: () -> Unit
    var onOpenInParser: (pathWithHash: String) -> Unit
    var onOpenX509Inspector: (pem: String) -> Unit
    var onBackToConfigure: () -> Unit
}

private enum class ResultViewTab {
    DECODED,
    RAW_CDN,
    ARTIFACTS,
}

private data class DecodedOtherDocState(
    val sdJwt: SdJwt? = null,
    val sdJwtKb: SdJwtKb? = null,
    val rawText: String? = null,
    val error: String? = null,
    val trustResult: TrustResult? = null,
)

private data class DecryptedEncState(
    val plaintext: EncryptedDocumentsPlaintext? = null,
    val error: String? = null,
    val mdocTrusts: List<TrustResult?> = emptyList(),
    val zkTrusts: List<TrustResult?> = emptyList(),
    val otherStates: List<DecodedOtherDocState> = emptyList(),
)

val ResultViewerPanel: FC<ResultViewerPanelProps> = FC { props ->
    var activeTab by useState(ResultViewTab.DECODED)
    var mdocTrusts by useState<Map<Int, TrustResult>>(emptyMap())
    var zkTrusts by useState<Map<Int, TrustResult>>(emptyMap())
    var otherStates by useState<Map<Int, DecodedOtherDocState>>(emptyMap())
    var encStates by useState<Map<Int, DecryptedEncState>>(emptyMap())
    var manualKeyInputs by useState<Map<Int, String>>(emptyMap())
    var manualNonceInputs by useState<Map<Int, String>>(emptyMap())
    val evalGenRef = useRef(0)
    val lastResultRef = useRef<VerifierResponseResult>(null)
    val remainingBudgetRef = useRef(DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE)
    val pendingMdocCleanupTimerRef = useRef<Int>(null)
    val lastPendingMdocHexRef = useRef<String>(null)

    useEffectWithCleanup(Unit) {
        onCleanup {
            pendingMdocCleanupTimerRef.current?.let { timerId ->
                window.clearTimeout(timerId)
                pendingMdocCleanupTimerRef.current = null
            }
            val pendingHex = lastPendingMdocHexRef.current
            if (pendingHex != null && window.localStorage.getItem("pending_mdoc_hex") == pendingHex) {
                window.localStorage.removeItem("pending_mdoc_hex")
            }
            lastPendingMdocHexRef.current = null
        }
    }

    suspend fun evaluateOtherDoc(
        otherDoc: OtherDocument,
        rt: VerifierRuntime?,
        remainingBudget: Int,
        canEvaluateTrust: Boolean,
        atTime: Instant,
    ): Pair<DecodedOtherDocState, Int> {
        if (remainingBudget <= 0) {
            return DecodedOtherDocState(
                error = "OtherDocument decompression budget exceeded (4 MiB aggregate limit)",
            ) to 0
        }
        return try {
            val decompressed = otherDoc.decompressData(maxSize = remainingBudget)
            val nextBudget = (remainingBudget - decompressed.size).coerceAtLeast(0)
            val text = decompressed.decodeToString()
            if (otherDoc.docFormat == "dc+sd-jwt") {
                val (sdJwt, sdJwtKb) = if (text.endsWith("~")) {
                    SdJwt.fromCompactSerialization(text) to null
                } else {
                    val kb = SdJwtKb.fromCompactSerialization(text)
                    kb.sdJwt to kb
                }
                val trust = if (canEvaluateTrust) {
                    try {
                        sdJwt.x5c?.let { chain ->
                            rt?.trustManager?.verify(
                                chain = chain.certificates,
                                atTime = atTime,
                                docType = sdJwt.credentialType,
                            )
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (_: Throwable) {
                        null
                    }
                } else {
                    null
                }
                DecodedOtherDocState(
                    sdJwt = sdJwt,
                    sdJwtKb = sdJwtKb,
                    rawText = text,
                    trustResult = trust,
                ) to nextBudget
            } else {
                DecodedOtherDocState(rawText = text) to nextBudget
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            DecodedOtherDocState(error = e.message ?: e.toString()) to remainingBudget
        }
    }

    suspend fun verifyTrustOrNull(
        rt: VerifierRuntime?,
        chain: X509CertChain?,
        atTime: Instant,
        docType: String,
    ): TrustResult? {
        if (chain == null || chain.certificates.isEmpty()) return null
        return try {
            rt?.trustManager?.verify(
                chain = chain.certificates,
                atTime = atTime,
                docType = docType,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            null
        }
    }

    suspend fun decryptEncBlock(
        encDoc: EncryptedDocuments,
        privKey: EcPrivateKey,
        encParams: org.multipaz.mdoc.request.EncryptionParameters,
        res: VerifierResponseResult,
        rt: VerifierRuntime?,
        remainingBudget: Int,
        canEvaluateTrust: Boolean,
        atTime: Instant,
    ): Pair<DecryptedEncState, Int> {
        return try {
            val transcript = res.sessionTranscript
                ?: throw IllegalStateException("Missing SessionTranscript for HPKE decryption")
            val plaintext = encDoc.decrypt(
                recipientPrivateKey = AsymmetricKey.anonymous(privKey),
                encryptionParameters = encParams,
                sessionTranscript = transcript,
                deviceRequest = res.deviceRequest,
                documentTypeRepository = props.docTypeRepo,
                atTime = atTime,
            )
            if (plaintext.zkDocuments.isNotEmpty()) {
                val encSessionTranscript = EncryptedDocuments.buildSessionTranscript(
                    originalSessionTranscript = transcript,
                    encryptionParameters = encParams,
                )
                val zkRepo = defaultVerifierZkSystemRepository()
                plaintext.zkDocuments.forEachIndexed { zIdx, zkDoc ->
                    try {
                        val requestedSpec = resolveAllowedZkSpec(
                            zkDoc = zkDoc,
                            deviceRequest = res.deviceRequest,
                            scopedDocRequestIds = encDoc.docRequestIds,
                        )
                        verifyZkDocument(
                            zkDoc = zkDoc,
                            effectiveSessionTranscript = encSessionTranscript,
                            requestedSpec = requestedSpec,
                            zkSystemRepository = zkRepo,
                            atTime = atTime,
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        throw IllegalStateException(
                            "ZK document #${zIdx + 1} verification failed: ${e.message ?: e}",
                            e,
                        )
                    }
                }
            }
            val allowBlockTrust = canEvaluateTrust
            val mTrusts = if (allowBlockTrust) {
                plaintext.documents.map { doc ->
                    verifyTrustOrNull(rt, doc.issuerCertChain, atTime, doc.docType)
                }
            } else {
                emptyList()
            }
            val zTrusts = if (allowBlockTrust) {
                plaintext.zkDocuments.map { zkDoc ->
                    verifyTrustOrNull(rt, zkDoc.documentData.msoX5chain, atTime, zkDoc.documentData.docType)
                }
            } else {
                emptyList()
            }
            var budget = remainingBudget
            val oStates = plaintext.otherDocuments.map { other ->
                val (st, nextBudget) = evaluateOtherDoc(
                    otherDoc = other,
                    rt = rt,
                    remainingBudget = budget,
                    canEvaluateTrust = allowBlockTrust,
                    atTime = atTime,
                )
                budget = nextBudget
                st
            }
            DecryptedEncState(
                plaintext = plaintext,
                mdocTrusts = mTrusts,
                zkTrusts = zTrusts,
                otherStates = oStates,
            ) to budget
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            DecryptedEncState(error = e.message ?: e.toString()) to remainingBudget
        }
    }

    useEffectWithCleanup(props.result, props.trustEntriesVersion) {
        val res = props.result
        val devResp = res?.deviceResponse
        val rt = props.runtime
        val gen = (evalGenRef.current ?: 0) + 1
        evalGenRef.current = gen

        if (lastResultRef.current !== res) {
            lastResultRef.current = res
            manualKeyInputs = emptyMap()
            manualNonceInputs = emptyMap()
        }

        mdocTrusts = emptyMap()
        zkTrusts = emptyMap()
        otherStates = emptyMap()
        encStates = emptyMap()

        if (res == null || devResp == null) return@useEffectWithCleanup

        val canEvaluateTrust = res.verificationStatus == "verified" &&
            res.verificationError.isEmpty() &&
            !res.zkpUnverified &&
            devResp.status == DeviceResponse.STATUS_OK
        val evalAtTime = Clock.System.now()

        val job: Job = mainScope.launch {
            val docs = try {
                devResp.documents
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                emptyList()
            }
            val mMap = linkedMapOf<Int, TrustResult>()
            if (canEvaluateTrust) {
                docs.forEachIndexed { idx, doc ->
                    if (!isActive || evalGenRef.current != gen) return@launch
                    try {
                        rt?.trustManager?.verify(
                            chain = doc.issuerCertChain.certificates,
                            atTime = evalAtTime,
                            docType = doc.docType,
                        )?.let {
                            mMap[idx] = it
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (_: Throwable) {
                    }
                }
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            mdocTrusts = mMap

            val zMap = linkedMapOf<Int, TrustResult>()
            if (canEvaluateTrust) {
                devResp.zkDocuments.forEachIndexed { idx, zkDoc ->
                    if (!isActive || evalGenRef.current != gen) return@launch
                    verifyTrustOrNull(
                        rt = rt,
                        chain = zkDoc.documentData.msoX5chain,
                        atTime = evalAtTime,
                        docType = zkDoc.documentData.docType,
                    )?.let {
                        zMap[idx] = it
                    }
                }
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            zkTrusts = zMap

            var remainingOtherBudget = DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE
            val oMap = linkedMapOf<Int, DecodedOtherDocState>()
            devResp.otherDocuments.forEachIndexed { idx, other ->
                if (!isActive || evalGenRef.current != gen) return@launch
                val (st, nextBudget) = evaluateOtherDoc(
                    otherDoc = other,
                    rt = rt,
                    remainingBudget = remainingOtherBudget,
                    canEvaluateTrust = canEvaluateTrust,
                    atTime = evalAtTime,
                )
                remainingOtherBudget = nextBudget
                oMap[idx] = st
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            otherStates = oMap

            val eMap = linkedMapOf<Int, DecryptedEncState>()
            if (res.decryptedEncryptedBlocks.isNotEmpty()) {
                for (outcome in res.decryptedEncryptedBlocks) {
                    if (!isActive || evalGenRef.current != gen) return@launch
                    val pt = outcome.plaintext
                    if (pt != null) {
                        val mTrusts = if (canEvaluateTrust) {
                            pt.documents.map { doc ->
                                verifyTrustOrNull(rt, doc.issuerCertChain, evalAtTime, doc.docType)
                            }
                        } else {
                            emptyList()
                        }
                        val zTrusts = if (canEvaluateTrust) {
                            pt.zkDocuments.map { zkDoc ->
                                verifyTrustOrNull(rt, zkDoc.documentData.msoX5chain, evalAtTime, zkDoc.documentData.docType)
                            }
                        } else {
                            emptyList()
                        }
                        val oStates = mutableListOf<DecodedOtherDocState>()
                        for (other in pt.otherDocuments) {
                            if (!isActive || evalGenRef.current != gen) return@launch
                            val (st, nextBudget) = evaluateOtherDoc(
                                otherDoc = other,
                                rt = rt,
                                remainingBudget = remainingOtherBudget,
                                canEvaluateTrust = canEvaluateTrust,
                                atTime = evalAtTime,
                            )
                            remainingOtherBudget = nextBudget
                            oStates += st
                        }
                        eMap[outcome.index] = DecryptedEncState(
                            plaintext = pt,
                            error = outcome.error,
                            mdocTrusts = mTrusts,
                            zkTrusts = zTrusts,
                            otherStates = oStates,
                        )
                    } else if (outcome.error != null) {
                        eMap[outcome.index] = DecryptedEncState(error = outcome.error)
                    }
                }
            } else {
                devResp.encryptedDocuments.forEachIndexed { idx, encDoc ->
                    if (!isActive || evalGenRef.current != gen) return@launch
                    val matchingReqId = encDoc.docRequestIds.firstOrNull { reqId ->
                        res.docEncryptionKeys.containsKey(reqId)
                    }
                    val privKey = matchingReqId?.let { res.docEncryptionKeys[it] }
                    val encParams = matchingReqId?.let {
                        res.deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
                    }
                    if (privKey != null && encParams != null) {
                        val (decState, nextBudget) = decryptEncBlock(
                            encDoc = encDoc,
                            privKey = privKey,
                            encParams = encParams,
                            res = res,
                            rt = rt,
                            remainingBudget = remainingOtherBudget,
                            canEvaluateTrust = canEvaluateTrust,
                            atTime = evalAtTime,
                        )
                        remainingOtherBudget = nextBudget
                        eMap[idx] = decState
                    }
                }
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            remainingBudgetRef.current = remainingOtherBudget
            encStates = eMap
        }
        onCleanup {
            job.cancel()
        }
    }

    fun formatInstant(instant: Instant?): String {
        if (instant == null) return "—"
        val ldt = instant.toLocalDateTime(TimeZone.UTC)
        val month = ldt.monthNumber.toString().padStart(2, '0')
        val day = ldt.dayOfMonth.toString().padStart(2, '0')
        val hour = ldt.hour.toString().padStart(2, '0')
        val min = ldt.minute.toString().padStart(2, '0')
        val sec = ldt.second.toString().padStart(2, '0')
        return "${ldt.year}-$month-$day $hour:$min:${sec}Z"
    }

    fun formatTimestampMs(epochMs: Long): String {
        if (epochMs <= 0L) return "—"
        return formatInstant(Instant.fromEpochMilliseconds(epochMs))
    }

    fun detectImageMime(bytes: ByteArray): String? {
        if (bytes.size < 4) return null
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF
        if (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF) return "image/jpeg"
        if (b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47) return "image/png"
        return null
    }

    fun ChildrenBuilder.renderTrustBadge(trust: TrustResult?, trustAllowed: Boolean = true) {
        val trusted = trustAllowed && trust?.isTrusted == true
        val isTestOnly = trusted && trust!!.trustPoints.any { it.metadata.testOnly }
        val disclaimers = if (trusted) {
            trust!!.trustPoints.mapNotNull { it.metadata.disclaimer?.takeIf { d -> d.isNotBlank() } }.distinct()
        } else {
            emptyList()
        }
        val label = when {
            !trustAllowed -> "⚠ Issuer Trust Not Evaluated (Unverified Claims)"
            trust == null && !props.hasTrustedIssuers -> "Trust Not Checked (No Issuers Added)"
            trust == null -> "Trust Not Evaluated"
            trusted && isTestOnly -> {
                val tpName = trust!!.trustPoints.firstOrNull()?.metadata?.displayName
                    ?: trust.trustPoints.firstOrNull()?.certificate?.subject?.commonName
                    ?: "Test IACA"
                "⚠ Test Issuer: $tpName"
            }
            trusted -> {
                val tpName = trust!!.trustPoints.firstOrNull()?.metadata?.displayName
                    ?: trust.trustPoints.firstOrNull()?.certificate?.subject?.commonName
                    ?: "Trusted IACA"
                "✓ Trusted Issuer: $tpName"
            }
            else -> {
                val err = trust.error?.message?.let { ": $it" } ?: ""
                "⚠ Untrusted Issuer$err"
            }
        }
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                span {
                    css {
                        background = Color(
                            when {
                                !trustAllowed -> "#450a0a"
                                trusted && isTestOnly -> "#78350f"
                                trusted -> "#064e3b"
                                trust == null -> "#334155"
                                else -> "#78350f"
                            }
                        )
                        color = Color(
                            when {
                                !trustAllowed -> "#fca5a5"
                                trusted && isTestOnly -> VerifierColors.AMBER_400
                                trusted -> VerifierColors.EMERALD_400
                                trust == null -> VerifierColors.SLATE_300
                                else -> VerifierColors.AMBER_400
                            }
                        )
                        if (isTestOnly) {
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                        }
                        padding = Padding(3.px, 10.px)
                        borderRadius = 999.px
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                    }
                    +label
                }
                if (!trusted && trustAllowed) {
                    button {
                        css {
                            background = Color("transparent")
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            color = Color(VerifierColors.SKY_400)
                            borderRadius = 6.px
                            padding = Padding(2.px, 8.px)
                            fontSize = 11.px
                            cursor = Cursor.pointer
                        }
                        onClick = { props.onOpenTrustedIssuers() }
                        +"Manage Trusted Issuers"
                    }
                }
            }
            if (disclaimers.isNotEmpty()) {
                div {
                    css {
                        background = Color("#451a03")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                        borderRadius = 6.px
                        padding = Padding(4.px, 8.px)
                        fontSize = 11.px
                        color = Color("#fde68a")
                    }
                    +"Trust Notice: ${disclaimers.joinToString(" • ")}"
                }
            }
        }
    }

    fun ChildrenBuilder.renderCertChainSection(
        title: String,
        certChain: X509CertChain,
        checkTime: Instant,
    ) {
        div {
            css {
                background = Color(VerifierColors.SLATE_950)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 8.px
                padding = 10.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 6.px
            }
            div {
                css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }
                +"$title (${certChain.certificates.size} certificate(s))"
            }
            certChain.certificates.forEachIndexed { idx, cert ->
                val certExpired = checkTime > cert.validityNotAfter
                val certNotYetValid = checkTime < cert.validityNotBefore
                div {
                    key = "$idx-${cert.subject.name}"
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        gap = 8.px
                        fontSize = 11.px
                        flexWrap = FlexWrap.wrap
                    }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                        span {
                            css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                            +"[$idx] ${cert.subject.name} (valid ${formatInstant(cert.validityNotBefore)} → ${formatInstant(cert.validityNotAfter)})"
                        }
                        if (certExpired) {
                            span {
                                css {
                                    background = Color("#7f1d1d")
                                    color = Color("#fecaca")
                                    padding = Padding(1.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +"EXPIRED"
                            }
                        } else if (certNotYetValid) {
                            span {
                                css {
                                    background = Color("#78350f")
                                    color = Color(VerifierColors.AMBER_400)
                                    padding = Padding(1.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +"NOT YET VALID"
                            }
                        }
                    }
                    button {
                        css {
                            padding = Padding(2.px, 8.px)
                            borderRadius = 5.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_900)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 10.px
                            cursor = Cursor.pointer
                        }
                        onClick = { props.onOpenX509Inspector(cert.toPem()) }
                        +"Inspect /x509"
                    }
                }
            }
        }
    }

    fun ChildrenBuilder.renderMdocCard(
        doc: MdocDocument,
        trustResult: TrustResult?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
        claimsVerified: Boolean,
        checkTime: Instant,
    ) {
        val docTypeMeta = props.docTypeRepo.getDocumentTypeForMdoc(doc.docType)
        val displayTitle = docTypeMeta?.displayName ?: doc.docType
        val isKeyless = doc.deviceAuth == null
        val authLabel = when (doc.deviceAuth) {
            is DeviceAuth.Signature -> "DeviceSigned: ECDSA"
            is DeviceAuth.Mac -> "DeviceSigned: MAC"
            null -> "⚠ Keyless (No DeviceAuth)"
        }
        val mso = try {
            doc.mso
        } catch (_: Throwable) {
            null
        }
        val issuerChain = try {
            doc.issuerCertChain
        } catch (_: Throwable) {
            null
        }
        val txResponses = try {
            doc.transactionResponse
        } catch (_: Throwable) {
            emptyMap()
        }

        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(if (claimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
            }

            if (!claimsVerified) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color("#fecaca")
                    }
                    +"⚠ UNVERIFIED CLAIMS — DeviceResponse verification did not pass; do not trust these claims."
                }
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.flexStart; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h4 {
                        css { fontSize = 16.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +displayTitle
                    }
                    span {
                        css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color(VerifierColors.SKY_400) }
                        +doc.docType
                    }
                    doc.docRequestIds?.let { ids ->
                        span {
                            css {
                                background = Color("#312e81")
                                color = Color("#c7d2fe")
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"docRequestIds: ${ids.joinToString(", ")}"
                        }
                    }
                    if (hpkeDecryptedBadge) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"HPKE DECRYPTED"
                        }
                    }
                }
                span {
                    css {
                        background = Color(if (isKeyless) "#78350f" else VerifierColors.SLATE_900)
                        color = Color(if (isKeyless) VerifierColors.AMBER_400 else VerifierColors.SLATE_300)
                        border = Border(1.px, LineStyle.solid, Color(if (isKeyless) VerifierColors.AMBER_500 else VerifierColors.SLATE_700))
                        padding = Padding(3.px, 9.px)
                        borderRadius = 6.px
                        fontSize = 11.px
                        if (isKeyless) {
                            fontWeight = FontWeight.bold
                        }
                    }
                    +authLabel
                }
            }

            renderTrustBadge(trustResult, trustAllowed = claimsVerified)

            if (mso != null) {
                val msoExpired = checkTime > mso.validUntil
                val msoNotYetValid = checkTime < mso.validFrom
                div {
                    css {
                        display = Display.flex
                        gap = 14.px
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                        fontSize = 11.px
                        color = Color(VerifierColors.SLATE_300)
                        background = Color(VerifierColors.SLATE_900)
                        padding = Padding(8.px, 12.px)
                        borderRadius = 8.px
                    }
                    span { +"MSO v${mso.version}" }
                    span { +"Digest: ${mso.digestAlgorithm.name}" }
                    span { +"Signed: ${formatInstant(mso.signedAt)}" }
                    span { +"Valid: ${formatInstant(mso.validFrom)} → ${formatInstant(mso.validUntil)}" }
                    mso.expectedUpdate?.let { exp -> span { +"Expected Update: ${formatInstant(exp)}" } }
                    if (msoExpired) {
                        span {
                            css {
                                background = Color("#7f1d1d")
                                color = Color("#fecaca")
                                padding = Padding(2.px, 6.px)
                                borderRadius = 4.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"EXPIRED"
                        }
                    } else if (msoNotYetValid) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 6.px)
                                borderRadius = 4.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"NOT YET VALID"
                        }
                    }
                }
            }

            // Issuer-Signed Namespaces
            doc.issuerNamespaces.data.forEach { (nsName, elems) ->
                val mdocNs = docTypeMeta?.mdocDocumentType?.namespaces?.get(nsName)
                div {
                    key = nsName
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    div {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400); fontFamily = FontFamily.monospace }
                        +"IssuerSigned • $nsName (${elems.size} elements)"
                    }
                    table {
                        css {
                            width = 100.pct
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 8.px
                            background = Color(VerifierColors.SLATE_950)
                        }
                        thead {
                            tr {
                                th {
                                    css { textAlign = TextAlign.left; padding = Padding(6.px, 10.px); fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                    +"Element"
                                }
                                th {
                                    css { textAlign = TextAlign.left; padding = Padding(6.px, 10.px); fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                    +"Value"
                                }
                            }
                        }
                        tbody {
                            elems.forEach { (elemId, signedItem) ->
                                val elementMeta = mdocNs?.dataElements?.get(elemId)
                                val displayLabel = elementMeta?.attribute?.displayName
                                val itemVal = signedItem.dataElementValue
                                val rendered = elementMeta?.renderValue(itemVal)
                                    ?: Cdn.encode(itemVal, CdnGeneratorOptions.Pretty)
                                val imgMime = (itemVal as? Bstr)?.value?.let { detectImageMime(it) }

                                tr {
                                    key = elemId
                                    css { borderTop = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)) }
                                    td {
                                        css { padding = Padding(6.px, 10.px); fontSize = 12.px; color = Color(VerifierColors.SLATE_100) }
                                        div {
                                            css { fontWeight = FontWeight.bold }
                                            +(displayLabel ?: elemId)
                                        }
                                        if (displayLabel != null) {
                                            div {
                                                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                                                +elemId
                                            }
                                        }
                                    }
                                    td {
                                        css { padding = Padding(6.px, 10.px); fontSize = 12.px; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                                        if (imgMime != null && itemVal is Bstr) {
                                            div {
                                                css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px }
                                                img {
                                                    src = "data:$imgMime;base64,${itemVal.value.toBase64()}"
                                                    alt = elemId
                                                    css { maxHeight = 120.px; borderRadius = 8.px; border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)) }
                                                }
                                                span {
                                                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                                    +"$imgMime (${itemVal.value.size} bytes)"
                                                }
                                            }
                                        } else {
                                            pre {
                                                css {
                                                    margin = 0.px
                                                    fontFamily = FontFamily.monospace
                                                    fontSize = 11.px
                                                    whiteSpace = web.cssom.WhiteSpace.preWrap
                                                }
                                                +rendered
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Device-Signed Namespaces
            if (doc.deviceNamespaces.data.isNotEmpty()) {
                doc.deviceNamespaces.data.forEach { (nsName, elems) ->
                    div {
                        key = "dev-$nsName"
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        div {
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(if (claimsVerified) VerifierColors.AMBER_400 else "#fca5a5"); fontFamily = FontFamily.monospace }
                            +if (claimsVerified) "DeviceSigned (Holder-Asserted, Not Issuer-Signed) • $nsName" else "DeviceSigned (UNVERIFIED) • $nsName"
                        }
                        elems.forEach { (k, v) ->
                            div {
                                key = k
                                css {
                                    fontSize = 11.px
                                    fontFamily = FontFamily.monospace
                                    background = Color(VerifierColors.SLATE_950)
                                    padding = Padding(6.px, 10.px)
                                    borderRadius = 6.px
                                    color = Color(VerifierColors.SLATE_100)
                                }
                                +"$k = ${Cdn.encode(v, CdnGeneratorOptions.Default)}"
                            }
                        }
                    }
                }
            }

            // Transaction responses
            if (txResponses.isNotEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 10.px
                    }
                    div {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.AMBER_400) }
                        +"Transaction Responses"
                    }
                    txResponses.forEach { (txId, mapVal) ->
                        div {
                            key = txId
                            css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); marginTop = 4.px }
                            +"$txId → ${mapVal.entries.joinToString(", ") { "${it.key}=${Cdn.encode(it.value)}" }}"
                        }
                    }
                }
            }

            if (doc.errors.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 11.px
                        color = Color("#fecaca")
                    }
                    +"Document Data Element Errors: ${doc.errors}"
                }
            }

            if (issuerChain != null) {
                renderCertChainSection("Issuer Certificate Chain", issuerChain, checkTime)
            }
        }
    }

    fun ChildrenBuilder.renderOtherDocCard(
        otherDoc: OtherDocument,
        state: DecodedOtherDocState?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
        claimsVerified: Boolean,
        checkTime: Instant,
    ) {
        val sdJwt = state?.sdJwt
        val isKeylessSdJwt = otherDoc.docFormat == "dc+sd-jwt" && sdJwt != null && state.sdJwtKb == null
        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(if (claimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }
            if (!claimsVerified) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color("#fecaca")
                    }
                    +"⚠ UNVERIFIED CLAIMS — DeviceResponse verification did not pass; treat this OtherDocument as unverified."
                }
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h4 {
                        css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"OtherDocument (${otherDoc.docFormat})"
                    }
                    otherDoc.docRequestIds?.let { ids ->
                        span {
                            css {
                                background = Color("#312e81")
                                color = Color("#c7d2fe")
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"docRequestIds: ${ids.joinToString(", ")}"
                        }
                    }
                    if (hpkeDecryptedBadge) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"HPKE DECRYPTED"
                        }
                    }
                }
                if (sdJwt != null) {
                    span {
                        css {
                            background = Color(if (isKeylessSdJwt) "#78350f" else VerifierColors.SLATE_900)
                            color = Color(if (isKeylessSdJwt) VerifierColors.AMBER_400 else VerifierColors.SLATE_300)
                            border = Border(1.px, LineStyle.solid, Color(if (isKeylessSdJwt) VerifierColors.AMBER_500 else VerifierColors.SLATE_700))
                            padding = Padding(3.px, 9.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            if (isKeylessSdJwt) {
                                fontWeight = FontWeight.bold
                            }
                        }
                        +if (isKeylessSdJwt) "⚠ Keyless (No Key Binding)" else "Key Binding: SD-JWT+KB"
                    }
                }
            }
            if (otherDoc.docFormat == "dc+sd-jwt") {
                renderTrustBadge(state?.trustResult, trustAllowed = claimsVerified)
            }
            if (sdJwt != null) {
                val sdValidFrom = try {
                    sdJwt.validFrom
                } catch (_: Throwable) {
                    null
                }
                val sdValidUntil = try {
                    sdJwt.validUntil
                } catch (_: Throwable) {
                    null
                }
                val sdExpired = sdValidUntil != null && checkTime > sdValidUntil
                val sdNotYetValid = sdValidFrom != null && checkTime < sdValidFrom
                if (sdValidFrom != null || sdValidUntil != null) {
                    div {
                        css {
                            display = Display.flex
                            gap = 10.px
                            flexWrap = FlexWrap.wrap
                            alignItems = AlignItems.center
                            fontSize = 11.px
                            color = Color(VerifierColors.SLATE_300)
                            background = Color(VerifierColors.SLATE_900)
                            padding = Padding(6.px, 10.px)
                            borderRadius = 8.px
                        }
                        sdValidFrom?.let { span { +"nbf: ${formatInstant(it)}" } }
                        sdValidUntil?.let { span { +"exp: ${formatInstant(it)}" } }
                        if (sdExpired) {
                            span {
                                css {
                                    background = Color("#7f1d1d")
                                    color = Color("#fecaca")
                                    padding = Padding(2.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +"EXPIRED"
                            }
                        } else if (sdNotYetValid) {
                            span {
                                css {
                                    background = Color("#78350f")
                                    color = Color(VerifierColors.AMBER_400)
                                    padding = Padding(2.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +"NOT YET VALID"
                            }
                        }
                    }
                }
            }
            when {
                state == null -> p {
                    css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                    +"Decompressing payload..."
                }
                state.error != null -> div {
                    css { fontSize = 12.px; color = Color("#fca5a5") }
                    +"Failed to decode ${otherDoc.docFormat}: ${state.error}"
                }
                state.sdJwt != null -> {
                    renderSdJwtDetails(
                        sdjwt = state.sdJwt,
                        parsedSdJwtKb = state.sdJwtKb,
                    )
                    state.sdJwt.x5c?.let { chain ->
                        renderCertChainSection("SD-JWT Issuer x5c Chain", chain, checkTime)
                    }
                }
                else -> pre {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 11.px
                        fontFamily = FontFamily.monospace
                        color = Color(VerifierColors.SLATE_100)
                        whiteSpace = web.cssom.WhiteSpace.preWrap
                    }
                    +(state.rawText ?: "")
                }
            }
        }
    }

    fun ChildrenBuilder.renderZkDocCard(
        zkDoc: ZkDocument,
        trustResult: TrustResult?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
        claimsVerified: Boolean,
        checkTime: Instant,
    ) {
        val data = zkDoc.documentData
        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(if (claimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }
            if (!claimsVerified) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color("#fecaca")
                    }
                    +"⚠ UNVERIFIED CLAIMS — Zero-Knowledge Proof verification failed or did not complete; treat this ZkDocument as unverified."
                }
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h4 {
                        css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                        +"ZK Document (${data.docType}) — Circuit: ${data.zkSystemSpecId}"
                    }
                    zkDoc.docRequestIds?.let { ids ->
                        span {
                            css {
                                background = Color("#312e81")
                                color = Color("#c7d2fe")
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"docRequestIds: ${ids.joinToString(", ")}"
                        }
                    }
                    if (claimsVerified) {
                        span {
                            css {
                                background = Color("#064e3b")
                                color = Color(VerifierColors.EMERALD_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"ZKP VERIFIED"
                        }
                    }
                    if (hpkeDecryptedBadge) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"HPKE DECRYPTED"
                        }
                    }
                }
            }
            renderTrustBadge(trustResult, trustAllowed = claimsVerified)
            div {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                +"Timestamp: ${formatInstant(data.timestamp)} • Proof Size: ${zkDoc.proof.size} bytes"
            }
            data.issuerSigned.forEach { (ns, elems) ->
                div {
                    key = ns
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        padding = 10.px
                        borderRadius = 8.px
                        fontSize = 11.px
                        fontFamily = FontFamily.monospace
                    }
                    div { css { color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }; +ns }
                    elems.forEach { (k, v) ->
                        div {
                            key = k
                            +"$k = ${Cdn.encode(v, CdnGeneratorOptions.Default)}"
                        }
                    }
                }
            }
            data.msoX5chain?.let { chain ->
                renderCertChainSection("ZK MSO Certificate Chain", chain, checkTime)
            }
        }
    }

    val res = props.result
    if (res == null) {
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 14.px
                padding = 32.px
                textAlign = TextAlign.center
                color = Color(VerifierColors.SLATE_400)
            }
            +"No active response yet. Configure and invoke a request to inspect results here."
        }
        return@FC
    }

    val devResp = res.deviceResponse
    val clearDocs = try {
        devResp?.documents ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }
    val verifiedOk = devResp != null &&
        res.transportError.isEmpty() &&
        res.verificationError.isEmpty() &&
        res.verificationStatus == "verified" &&
        !res.zkpUnverified &&
        devResp.status == DeviceResponse.STATUS_OK
    val checkTime = Clock.System.now()
    val (statusBg, statusFg, statusLabel) = when {
        res.transportError.isNotEmpty() -> Triple("#7f1d1d", "#fecaca", "TRANSPORT ERROR")
        res.verificationStatus == "failed" -> Triple("#7f1d1d", "#fecaca", "VERIFICATION FAILED")
        res.zkpUnverified -> Triple("#78350f", VerifierColors.AMBER_400, "UNVERIFIED • ZKP NOT CHECKED")
        res.verificationStatus == "partial" -> Triple("#78350f", VerifierColors.AMBER_400, "PARTIALLY VERIFIED")
        verifiedOk -> Triple("#064e3b", VerifierColors.EMERALD_400, "SIGNATURE & DIGEST VERIFIED")
        else -> Triple("#7f1d1d", "#fecaca", "VERIFICATION FAILED")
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
        }

        // Top Summary Strip
        div {
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 10.px
                padding = 14.px
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 10.px
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h3 {
                        css { fontSize = 17.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +res.title
                    }
                    span {
                        css {
                            background = Color("#312e81")
                            color = Color("#e0e7ff")
                            padding = Padding(2.px, 8.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +res.transport.label
                    }
                    span {
                        css {
                            background = Color(statusBg)
                            color = Color(statusFg)
                            padding = Padding(2.px, 8.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +statusLabel
                    }
                }
                div {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    val statusNum = devResp?.status?.toString() ?: "—"
                    +"Time: ${formatTimestampMs(res.timestampEpochMs)} • DeviceResponse.status=$statusNum • Clear: ${clearDocs.size} • Other: ${devResp?.otherDocuments?.size ?: 0} • Encrypted: ${devResp?.encryptedDocuments?.size ?: 0} • ZK: ${devResp?.zkDocuments?.size ?: 0}"
                }
            }

            button {
                css {
                    padding = Padding(7.px, 12.px)
                    borderRadius = 8.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                    background = Color(VerifierColors.SLATE_900)
                    color = Color(VerifierColors.SLATE_100)
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                }
                onClick = { props.onBackToConfigure() }
                +"← Back to Request Workbench"
            }
        }

        if (res.transportError.isNotEmpty()) {
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                    borderRadius = 8.px
                    padding = 12.px
                    fontSize = 12.px
                    color = Color("#fecaca")
                }
                +"Transport Error: ${res.transportError}"
            }
        }

        if (res.verificationError.isNotEmpty()) {
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                    borderRadius = 8.px
                    padding = 12.px
                    fontSize = 12.px
                    color = Color("#fecaca")
                }
                +"Verification Error: ${res.verificationError}"
            }
        }

        // Sub-tabs
        div {
            css { display = Display.flex; gap = 8.px }
            listOf(
                ResultViewTab.DECODED to "Decoded Credentials",
                ResultViewTab.RAW_CDN to "Raw CBOR / CDN",
                ResultViewTab.ARTIFACTS to "Hex & Artifacts",
            ).forEach { (tab, text) ->
                val active = activeTab == tab
                button {
                    css {
                        padding = Padding(6.px, 12.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700))
                        background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                        color = Color("#ffffff")
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { activeTab = tab }
                    +text
                }
            }
        }

        when (activeTab) {
            ResultViewTab.DECODED -> {
                if (devResp == null) {
                    p {
                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                        +"No DeviceResponse decoded for this transaction."
                    }
                } else {
                    clearDocs.forEachIndexed { idx, doc ->
                        renderMdocCard(doc, mdocTrusts[idx], hpkeDecryptedBadge = false, cardKey = "clear-$idx", claimsVerified = verifiedOk, checkTime = checkTime)
                    }
                    devResp.otherDocuments.forEachIndexed { idx, other ->
                        renderOtherDocCard(other, otherStates[idx], hpkeDecryptedBadge = false, cardKey = "other-$idx", claimsVerified = verifiedOk, checkTime = checkTime)
                    }
                    devResp.zkDocuments.forEachIndexed { idx, zdoc ->
                        renderZkDocCard(zdoc, zkTrusts[idx], hpkeDecryptedBadge = false, cardKey = "zk-$idx", claimsVerified = verifiedOk, checkTime = checkTime)
                    }
                    devResp.encryptedDocuments.forEachIndexed { idx, encDoc ->
                        val decState = encStates[idx]
                        div {
                            key = "enc-$idx"
                            css {
                                background = Color("#1e1b4b")
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                                borderRadius = 12.px
                                padding = 14.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 10.px
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                h4 {
                                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.AMBER_400) }
                                    +"EncryptedDocuments Block #$idx (docRequestIds=${encDoc.docRequestIds.joinToString(", ")})"
                                }
                                span {
                                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                                    +"Ciphertext: ${encDoc.ciphertext.size} bytes"
                                }
                            }

                            when {
                                decState?.plaintext != null -> {
                                    val blockClaimsVerified = verifiedOk && decState.error == null
                                    decState.plaintext.documents.forEachIndexed { j, doc ->
                                        renderMdocCard(doc, decState.mdocTrusts.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-doc-$j", claimsVerified = blockClaimsVerified, checkTime = checkTime)
                                    }
                                    decState.plaintext.otherDocuments.forEachIndexed { j, other ->
                                        renderOtherDocCard(other, decState.otherStates.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-other-$j", claimsVerified = blockClaimsVerified, checkTime = checkTime)
                                    }
                                    decState.plaintext.zkDocuments.forEachIndexed { j, zdoc ->
                                        renderZkDocCard(zdoc, decState.zkTrusts.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-zk-$j", claimsVerified = blockClaimsVerified, checkTime = checkTime)
                                    }
                                }
                                else -> {
                                    if (decState?.error != null) {
                                        div {
                                            css { fontSize = 12.px; color = Color("#fecaca") }
                                            +"Decryption Error: ${decState.error}"
                                        }
                                    } else {
                                        p {
                                            css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                                            +"Provide the P-256 recipient private key (PEM / JWK / COSE Key) to decrypt this EncryptedDocuments payload:"
                                        }
                                    }
                                    textarea {
                                        placeholder = "Paste P-256 recipient private key (PEM / JWK / COSE Key)..."
                                        value = manualKeyInputs[idx] ?: ""
                                        onChange = { manualKeyInputs = manualKeyInputs + (idx to it.target.value) }
                                        rows = 3
                                        css {
                                            width = 100.pct
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 8.px
                                            padding = 8.px
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                            resize = Resize.vertical
                                        }
                                    }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Optional docResponseEncryption nonce hex override (if omitted, uses request nonce)"
                                        value = manualNonceInputs[idx] ?: ""
                                        onChange = { manualNonceInputs = manualNonceInputs + (idx to it.target.value) }
                                        css {
                                            width = 100.pct
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(6.px, 10.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                                        button {
                                            css {
                                                padding = Padding(6.px, 14.px)
                                                borderRadius = 8.px
                                                border = None.none
                                                background = Color(VerifierColors.AMBER_500)
                                                color = Color("#0f172a")
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                val gen = evalGenRef.current
                                                val keyRaw = manualKeyInputs[idx] ?: ""
                                                val reqId = encDoc.docRequestIds.firstOrNull()
                                                mainScope.launch {
                                                    var parsed: EcPrivateKey? = null
                                                    try {
                                                        val candidate = parsePrivateKeyFromInput(keyRaw) as? EcPrivateKey
                                                            ?: throw IllegalArgumentException("HPKE docResponseEncryption requires an EC P-256 private key")
                                                        parsed = candidate
                                                        val reqEnc = reqId?.let {
                                                            res.deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
                                                        }
                                                        val overrideNonce = manualNonceInputs[idx]?.trim() ?: ""
                                                        val encParams = when {
                                                            reqEnc != null -> reqEnc
                                                            overrideNonce.isNotEmpty() -> org.multipaz.mdoc.request.EncryptionParameters.fromValues(
                                                                recipientPublicKey = candidate.publicKey,
                                                                recipientCertificates = emptyList(),
                                                                nonce = ByteString(overrideNonce.fromHex()),
                                                            )
                                                            else -> {
                                                                if (evalGenRef.current == gen) {
                                                                    encStates = encStates + (
                                                                        idx to DecryptedEncState(
                                                                            error = "Missing request EncryptionParameters; provide nonce hex above to construct parameters."
                                                                        )
                                                                    )
                                                                }
                                                                return@launch
                                                            }
                                                        }
                                                        val currentBudget = remainingBudgetRef.current
                                                            ?: DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE
                                                        val (newState, nextBudget) = decryptEncBlock(
                                                            encDoc = encDoc,
                                                            privKey = candidate,
                                                            encParams = encParams,
                                                            res = res,
                                                            rt = props.runtime,
                                                            remainingBudget = currentBudget,
                                                            canEvaluateTrust = verifiedOk,
                                                            atTime = checkTime,
                                                        )
                                                        if (evalGenRef.current == gen) {
                                                            remainingBudgetRef.current = nextBudget
                                                            encStates = encStates + (idx to newState)
                                                        }
                                                    } catch (e: CancellationException) {
                                                        throw e
                                                    } catch (e: Error) {
                                                        throw e
                                                    } catch (e: Throwable) {
                                                        if (evalGenRef.current == gen) {
                                                            encStates = encStates + (idx to DecryptedEncState(error = e.message ?: e.toString()))
                                                        }
                                                    } finally {
                                                        try {
                                                            parsed?.close()
                                                        } catch (_: Throwable) {
                                                        }
                                                        if (evalGenRef.current == gen) {
                                                            manualKeyInputs = manualKeyInputs - idx
                                                        }
                                                    }
                                                }
                                            }
                                            +"Decrypt EncryptedDocuments"
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (devResp.documentErrors.isNotEmpty()) {
                        div {
                            css {
                                background = Color("#450a0a")
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                                borderRadius = 10.px
                                padding = 12.px
                            }
                            div {
                                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#fecaca") }
                                +"documentErrors (${devResp.documentErrors.size})"
                            }
                            devResp.documentErrors.forEachIndexed { idx, errMap ->
                                div {
                                    key = "docerr-$idx"
                                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color("#fecaca"); marginTop = 4.px }
                                    +"[$idx] $errMap"
                                }
                            }
                        }
                    }
                }
            }

            ResultViewTab.RAW_CDN -> {
                if (res.rawResponseHex.isNotEmpty()) {
                    val cdnText = try {
                        Cdn.encode(Cbor.decode(res.rawResponseHex.fromHex()), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render DeviceResponse CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"DeviceResponse CBOR Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = cdnText
                        maxHeight = 420.px
                    }
                }
                if (res.rawSessionTranscriptHex.isNotEmpty()) {
                    val stText = try {
                        Cdn.encode(Cbor.decode(res.rawSessionTranscriptHex.fromHex()), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render SessionTranscript CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"SessionTranscript CBOR Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = stText
                        maxHeight = 240.px
                    }
                }
                if (res.rawRequestHex.isNotEmpty()) {
                    val reqText = try {
                        Cdn.encode(Cbor.decode(res.rawRequestHex.fromHex()), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render DeviceRequest CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"DeviceRequest CBOR Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = reqText
                        maxHeight = 280.px
                    }
                }
                if (res.readerEngagementUri.contains("://") || res.readerEngagementUri.startsWith("mdoc:")) {
                    val isDeviceQr = res.transport == VerifierTransport.PROXIMITY_BLE_DEVICE_QR
                    val diagTitle = if (isDeviceQr) "DeviceEngagement CBOR" else "ReaderEngagement CBOR"
                    val reText = try {
                        val b64Payload = if (res.readerEngagementUri.contains("://")) {
                            res.readerEngagementUri.substringAfter("://")
                        } else {
                            res.readerEngagementUri.removePrefix("mdoc:")
                        }
                        val rawBytes = b64Payload.fromBase64Url()
                        Cdn.encode(Cbor.decode(rawBytes), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render $diagTitle CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"$diagTitle Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = reText
                        maxHeight = 240.px
                    }
                }
            }

            ResultViewTab.ARTIFACTS -> {
                div {
                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                    if (res.rawResponseHex.isNotEmpty()) {
                        button {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val hex = res.rawResponseHex
                                window.localStorage.setItem("pending_mdoc_hex", hex)
                                lastPendingMdocHexRef.current = hex
                                pendingMdocCleanupTimerRef.current?.let { window.clearTimeout(it) }
                                pendingMdocCleanupTimerRef.current = window.setTimeout(
                                    {
                                        if (window.localStorage.getItem("pending_mdoc_hex") == hex) {
                                            window.localStorage.removeItem("pending_mdoc_hex")
                                        }
                                        if (lastPendingMdocHexRef.current == hex) {
                                            lastPendingMdocHexRef.current = null
                                        }
                                        pendingMdocCleanupTimerRef.current = null
                                    },
                                    15_000,
                                )
                                props.onOpenInParser("/mdocDeviceResponse")
                            }
                            +"Open in DeviceResponse Parser ↗"
                        }
                    }
                    if (res.rawRequestHex.isNotEmpty()) {
                        button {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { props.onOpenInParser("/mdocDeviceRequest#${res.rawRequestHex}") }
                            +"Open in DeviceRequest Parser ↗"
                        }
                    }
                }

                val engagementUriLabel = when (res.transport) {
                    VerifierTransport.PROXIMITY_BLE_READER_QR -> "Proximity Reader QR URI"
                    VerifierTransport.PROXIMITY_BLE_DEVICE_QR -> "Proximity Device QR URI"
                    else -> "Annex A ReaderEngagement URI"
                }
                listOf(
                    "DeviceResponse CBOR Hex" to res.rawResponseHex,
                    "DeviceRequest CBOR Hex" to res.rawRequestHex,
                    "SessionTranscript CBOR Hex" to res.rawSessionTranscriptHex,
                    "EncryptionInfo CBOR Hex" to res.rawEncryptionInfoHex,
                    "W3C DC API Request JSON" to res.rawW3cJson,
                    engagementUriLabel to res.readerEngagementUri,
                ).filter { it.second.isNotEmpty() }.forEach { (labelText, valueText) ->
                    div {
                        key = labelText
                        div {
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300); marginBottom = 4.px }
                            +labelText
                        }
                        pre {
                            css {
                                background = Color(VerifierColors.SLATE_950)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                borderRadius = 8.px
                                padding = 10.px
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                                color = Color(VerifierColors.SLATE_100)
                                wordBreak = WordBreak.breakAll
                                whiteSpace = web.cssom.WhiteSpace.preWrap
                                maxHeight = 160.px
                                overflowY = "auto".unsafeCast<Overflow>()
                            }
                            +valueText
                        }
                    }
                }
            }
        }
    }
}
