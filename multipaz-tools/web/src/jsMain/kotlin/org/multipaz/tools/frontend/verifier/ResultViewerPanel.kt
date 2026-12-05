@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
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
import react.useEffect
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

    suspend fun evaluateOtherDoc(
        otherDoc: OtherDocument,
        rt: VerifierRuntime?,
    ): DecodedOtherDocState {
        return try {
            val decompressed = otherDoc.decompressData()
            val text = decompressed.decodeToString()
            if (otherDoc.docFormat == "dc+sd-jwt") {
                val (sdJwt, sdJwtKb) = if (text.endsWith("~")) {
                    SdJwt.fromCompactSerialization(text) to null
                } else {
                    val kb = SdJwtKb.fromCompactSerialization(text)
                    kb.sdJwt to kb
                }
                val trust = sdJwt.x5c?.let { chain ->
                    rt?.trustManager?.verify(chain = chain.certificates)
                }
                DecodedOtherDocState(
                    sdJwt = sdJwt,
                    sdJwtKb = sdJwtKb,
                    rawText = text,
                    trustResult = trust,
                )
            } else {
                DecodedOtherDocState(rawText = text)
            }
        } catch (e: Throwable) {
            DecodedOtherDocState(error = e.message ?: e.toString())
        }
    }

    suspend fun decryptEncBlock(
        encDoc: EncryptedDocuments,
        privKey: EcPrivateKey,
        encParams: org.multipaz.mdoc.request.EncryptionParameters,
        res: VerifierResponseResult,
        rt: VerifierRuntime?,
    ): DecryptedEncState {
        return try {
            val transcript = res.sessionTranscript
                ?: throw IllegalStateException("Missing SessionTranscript for HPKE decryption")
            val plaintext = encDoc.decrypt(
                recipientPrivateKey = AsymmetricKey.anonymous(privKey),
                encryptionParameters = encParams,
                sessionTranscript = transcript,
                deviceRequest = res.deviceRequest,
                documentTypeRepository = props.docTypeRepo,
            )
            val mTrusts = plaintext.documents.map { doc ->
                try {
                    rt?.trustManager?.verify(chain = doc.issuerCertChain.certificates, docType = doc.docType)
                } catch (_: Throwable) {
                    null
                }
            }
            val zTrusts = plaintext.zkDocuments.map { zdoc ->
                try {
                    zdoc.documentData.msoX5chain?.let { chain ->
                        rt?.trustManager?.verify(chain = chain.certificates, docType = zdoc.documentData.docType)
                    }
                } catch (_: Throwable) {
                    null
                }
            }
            val oStates = plaintext.otherDocuments.map { evaluateOtherDoc(it, rt) }
            DecryptedEncState(
                plaintext = plaintext,
                mdocTrusts = mTrusts,
                zkTrusts = zTrusts,
                otherStates = oStates,
            )
        } catch (e: Throwable) {
            DecryptedEncState(error = e.message ?: e.toString())
        }
    }

    useEffect(props.result, props.trustEntriesVersion) {
        val res = props.result
        val devResp = res?.deviceResponse
        val rt = props.runtime
        mdocTrusts = emptyMap()
        zkTrusts = emptyMap()
        otherStates = emptyMap()
        encStates = emptyMap()

        if (res == null || devResp == null) return@useEffect

        mainScope.launch {
            val docs = try {
                devResp.documents
            } catch (_: Throwable) {
                emptyList()
            }
            val mMap = linkedMapOf<Int, TrustResult>()
            docs.forEachIndexed { idx, doc ->
                try {
                    rt?.trustManager?.verify(chain = doc.issuerCertChain.certificates, docType = doc.docType)?.let {
                        mMap[idx] = it
                    }
                } catch (_: Throwable) {
                }
            }
            mdocTrusts = mMap

            val zMap = linkedMapOf<Int, TrustResult>()
            devResp.zkDocuments.forEachIndexed { idx, zdoc ->
                try {
                    zdoc.documentData.msoX5chain?.let { chain ->
                        rt?.trustManager?.verify(chain = chain.certificates, docType = zdoc.documentData.docType)
                    }?.let { zMap[idx] = it }
                } catch (_: Throwable) {
                }
            }
            zkTrusts = zMap

            val oMap = linkedMapOf<Int, DecodedOtherDocState>()
            devResp.otherDocuments.forEachIndexed { idx, other ->
                oMap[idx] = evaluateOtherDoc(other, rt)
            }
            otherStates = oMap

            val eMap = linkedMapOf<Int, DecryptedEncState>()
            devResp.encryptedDocuments.forEachIndexed { idx, encDoc ->
                val matchingReqId = encDoc.docRequestIds.firstOrNull { reqId ->
                    res.docEncryptionKeys.containsKey(reqId)
                }
                val privKey = matchingReqId?.let { res.docEncryptionKeys[it] }
                val encParams = matchingReqId?.let {
                    res.deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
                }
                if (privKey != null && encParams != null) {
                    eMap[idx] = decryptEncBlock(encDoc, privKey, encParams, res, rt)
                }
            }
            encStates = eMap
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

    fun ChildrenBuilder.renderTrustBadge(trust: TrustResult?) {
        val trusted = trust?.isTrusted == true
        val label = when {
            trust == null && !props.hasTrustedIssuers -> "Trust Not Checked (No Issuers Added)"
            trust == null -> "Trust Not Evaluated"
            trusted -> {
                val tpName = trust.trustPoints.firstOrNull()?.metadata?.displayName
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
            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
            span {
                css {
                    background = Color(
                        when {
                            trusted -> "#064e3b"
                            trust == null -> "#334155"
                            else -> "#78350f"
                        }
                    )
                    color = Color(
                        when {
                            trusted -> VerifierColors.EMERALD_400
                            trust == null -> VerifierColors.SLATE_300
                            else -> VerifierColors.AMBER_400
                        }
                    )
                    padding = Padding(3.px, 10.px)
                    borderRadius = 999.px
                    fontSize = 11.px
                    fontWeight = FontWeight.bold
                }
                +label
            }
            if (!trusted) {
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
    }

    fun ChildrenBuilder.renderCertChainSection(title: String, certChain: X509CertChain) {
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
                    span {
                        css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                        +"[$idx] ${cert.subject.name} (valid ${formatInstant(cert.validityNotBefore)} → ${formatInstant(cert.validityNotAfter)})"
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
    ) {
        val docTypeMeta = props.docTypeRepo.getDocumentTypeForMdoc(doc.docType)
        val displayTitle = docTypeMeta?.displayName ?: doc.docType
        val authLabel = when (doc.deviceAuth) {
            is DeviceAuth.Signature -> "DeviceSigned: ECDSA"
            is DeviceAuth.Mac -> "DeviceSigned: MAC"
            null -> "Keyless (No DeviceAuth)"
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
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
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
                        background = Color(VerifierColors.SLATE_900)
                        color = Color(VerifierColors.SLATE_300)
                        padding = Padding(3.px, 9.px)
                        borderRadius = 6.px
                        fontSize = 11.px
                    }
                    +authLabel
                }
            }

            renderTrustBadge(trustResult)

            if (mso != null) {
                div {
                    css {
                        display = Display.flex
                        gap = 14.px
                        flexWrap = FlexWrap.wrap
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
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.EMERALD_400); fontFamily = FontFamily.monospace }
                            +"DeviceSigned • $nsName"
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
                renderCertChainSection("Issuer Certificate Chain", issuerChain)
            }
        }
    }

    fun ChildrenBuilder.renderOtherDocCard(
        otherDoc: OtherDocument,
        state: DecodedOtherDocState?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
    ) {
        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px }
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
            }
            if (otherDoc.docFormat == "dc+sd-jwt") {
                renderTrustBadge(state?.trustResult)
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
                        renderCertChainSection("SD-JWT Issuer x5c Chain", chain)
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
    ) {
        val data = zkDoc.documentData
        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.VIOLET_400))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                h4 {
                    css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                    +"ZK Document (${data.docType}) — Circuit: ${data.zkSystemSpecId}"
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
            div {
                css {
                    background = Color("#1e1b4b")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.VIOLET_400))
                    borderRadius = 8.px
                    padding = Padding(8.px, 12.px)
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    color = Color("#ddd6fe")
                }
                +"Client-side ZKP verification pending WASM support."
            }
            renderTrustBadge(trustResult)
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
                renderCertChainSection("ZK MSO Certificate Chain", chain)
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
            +"No active response selected. Invoke a request or select an entry from the Transaction Log."
        }
        return@FC
    }

    val devResp = res.deviceResponse
    val clearDocs = try {
        devResp?.documents ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }
    val verifiedOk = devResp != null && res.transportError.isEmpty() && res.verificationError.isEmpty()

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
                            background = Color(if (verifiedOk) "#064e3b" else "#7f1d1d")
                            color = Color(if (verifiedOk) VerifierColors.EMERALD_400 else "#fecaca")
                            padding = Padding(2.px, 8.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +when {
                            res.transportError.isNotEmpty() -> "TRANSPORT ERROR"
                            res.verificationError.isNotEmpty() -> "VERIFICATION FAILED"
                            else -> "SIGNATURE & DIGEST VERIFIED"
                        }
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
                        renderMdocCard(doc, mdocTrusts[idx], hpkeDecryptedBadge = false, cardKey = "clear-$idx")
                    }
                    devResp.otherDocuments.forEachIndexed { idx, other ->
                        renderOtherDocCard(other, otherStates[idx], hpkeDecryptedBadge = false, cardKey = "other-$idx")
                    }
                    devResp.zkDocuments.forEachIndexed { idx, zdoc ->
                        renderZkDocCard(zdoc, zkTrusts[idx], hpkeDecryptedBadge = false, cardKey = "zk-$idx")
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
                                    decState.plaintext.documents.forEachIndexed { j, doc ->
                                        renderMdocCard(doc, decState.mdocTrusts.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-doc-$j")
                                    }
                                    decState.plaintext.otherDocuments.forEachIndexed { j, other ->
                                        renderOtherDocCard(other, decState.otherStates.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-other-$j")
                                    }
                                    decState.plaintext.zkDocuments.forEachIndexed { j, zdoc ->
                                        renderZkDocCard(zdoc, decState.zkTrusts.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-zk-$j")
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
                                                val keyRaw = manualKeyInputs[idx] ?: ""
                                                val reqId = encDoc.docRequestIds.firstOrNull()
                                                mainScope.launch {
                                                    val parsed = try {
                                                        parsePrivateKeyFromInput(keyRaw) as? EcPrivateKey
                                                            ?: throw IllegalArgumentException("HPKE docResponseEncryption requires an EC P-256 private key")
                                                    } catch (e: Throwable) {
                                                        encStates = encStates + (idx to DecryptedEncState(error = e.message ?: e.toString()))
                                                        return@launch
                                                    }
                                                    val reqEnc = reqId?.let {
                                                        res.deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
                                                    }
                                                    val overrideNonce = manualNonceInputs[idx]?.trim() ?: ""
                                                    val encParams = when {
                                                        reqEnc != null -> reqEnc
                                                        overrideNonce.isNotEmpty() -> org.multipaz.mdoc.request.EncryptionParameters.fromValues(
                                                            recipientPublicKey = parsed.publicKey,
                                                            recipientCertificates = emptyList(),
                                                            nonce = ByteString(overrideNonce.fromHex()),
                                                        )
                                                        else -> {
                                                            encStates = encStates + (
                                                                idx to DecryptedEncState(
                                                                    error = "Missing request EncryptionParameters; provide nonce hex above to construct parameters."
                                                                )
                                                            )
                                                            return@launch
                                                        }
                                                    }
                                                    val newState = decryptEncBlock(encDoc, parsed, encParams, res, props.runtime)
                                                    encStates = encStates + (idx to newState)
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
                            onClick = { props.onOpenInParser("/mdocDeviceResponse#${res.rawResponseHex}") }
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
