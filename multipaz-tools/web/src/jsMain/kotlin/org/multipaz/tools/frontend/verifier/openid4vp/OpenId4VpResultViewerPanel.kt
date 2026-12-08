@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.renderSdJwtDetails
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.badgeChip
import org.multipaz.tools.frontend.verifier.decodeSafeRasterImageDataUri
import org.multipaz.tools.frontend.verifier.detectImageMime
import org.multipaz.tools.frontend.verifier.formatInstant
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import org.multipaz.tools.frontend.verifier.renderCertChainSection
import org.multipaz.tools.frontend.verifier.renderTrustBadge
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toHex
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.table
import react.dom.html.ReactHTML.tbody
import react.dom.html.ReactHTML.td
import react.dom.html.ReactHTML.th
import react.dom.html.ReactHTML.thead
import react.dom.html.ReactHTML.tr
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Auto
import web.cssom.Border
import web.cssom.BorderCollapse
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
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.pct
import web.cssom.px

external interface OpenId4VpResultViewerPanelProps : Props {
    var result: OpenId4VpVerificationResult?
    var hasTrustedIssuers: Boolean
    var onOpenTrustedIssuers: () -> Unit
    var onOpenX509Inspector: (pem: String) -> Unit
    var onBackToConfigure: () -> Unit
}

private enum class OpenId4VpResultTab {
    DECODED,
    RAW_ARTIFACTS,
}

private val IMAGE_CLAIM_LEAF_NAMES = setOf("portrait", "picture", "photo", "signature_usual_mark")

val OpenId4VpResultViewerPanel: FC<OpenId4VpResultViewerPanelProps> = FC { props ->
    var activeTab by useState(OpenId4VpResultTab.DECODED)
    var copiedKey by useState<String?>(null)
    var expandedSdJwtCards by useState<Set<String>>(emptySet())
    var parsedSdJwtCache by useState<Map<String, Pair<SdJwt, SdJwtKb?>>>(emptyMap())

    val pendingTimerRef = useRef<Int>(null)
    val lastPendingHexRef = useRef<String>(null)

    useEffectWithCleanup(Unit) {
        onCleanup {
            pendingTimerRef.current?.let { window.clearTimeout(it) }
            val hex = lastPendingHexRef.current
            if (hex != null && window.localStorage.getItem("pending_mdoc_hex") == hex) {
                window.localStorage.removeItem("pending_mdoc_hex")
            }
        }
    }

    val result = props.result
    if (result == null) {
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

    val (statusBg, statusFg, statusLabel) = when (result.status) {
        OpenId4VpVerificationStatus.VERIFIED -> Triple("#064e3b", VerifierColors.EMERALD_400, "VERIFIED")
        OpenId4VpVerificationStatus.WARNING -> Triple("#78350f", VerifierColors.AMBER_400, "VERIFIED • CHECK TRUST")
        OpenId4VpVerificationStatus.WALLET_ERROR -> Triple("#78350f", VerifierColors.AMBER_400, "WALLET ERROR")
        OpenId4VpVerificationStatus.FAILED -> Triple("#7f1d1d", "#fecaca", "VERIFICATION FAILED")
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
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h3 {
                        css { margin = 0.px; fontSize = 17.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"OpenID4VP Verification Result"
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
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                    badgeChip(result.protocolLabel, VerifierColors.SLATE_900, VerifierColors.SLATE_300)
                    badgeChip("mode=${result.responseModeWire}", "#1e3a8a", "#93c5fd")
                    if (result.wasEncrypted) {
                        if (result.jweDecrypted) {
                            badgeChip("JWE Decrypted (${result.encryptionSummary ?: "ECDH-ES"})", "#064e3b", VerifierColors.EMERALD_400)
                        } else {
                            badgeChip("JWE Decryption Failed (${result.encryptionSummary ?: "ECDH-ES"})", "#7f1d1d", "#fecaca")
                        }
                    } else {
                        badgeChip("Unencrypted Response", VerifierColors.SLATE_700, VerifierColors.SLATE_300)
                    }
                    result.apvVerified?.let { apv ->
                        badgeChip(if (apv) "APV Nonce Bound" else "APV Check Failed", if (apv) "#064e3b" else "#7f1d1d", VerifierColors.SLATE_100)
                    }
                    result.stateVerified?.let { st ->
                        badgeChip(if (st) "State Verified" else "State Mismatch", if (st) "#064e3b" else "#7f1d1d", VerifierColors.SLATE_100)
                    }
                    result.negotiationTrace?.walletNonce?.takeIf { it.isNotBlank() }?.let {
                        badgeChip("wallet_nonce Bound", "#1e3a8a", "#93c5fd")
                    }
                }
                div {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +"Time: ${formatInstant(result.checkedAt)} (${result.durationMs}ms) • Presentations: ${result.verifiedPresentations.size}"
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

        val errDetails = buildList {
            result.walletError?.let { code ->
                val desc = result.walletErrorDescription?.takeIf { it.isNotBlank() }?.let { ": $it" }.orEmpty()
                add("Wallet Error ($code)$desc")
            }
            result.errorMessage?.takeIf { it.isNotBlank() }?.let { msg ->
                if (none { it.contains(msg) }) add(msg)
            }
        }
        if (errDetails.isNotEmpty()) {
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                    borderRadius = 8.px
                    padding = 12.px
                    fontSize = 12.px
                    color = Color("#fecaca")
                    wordBreak = WordBreak.breakAll
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 4.px
                }
                errDetails.forEachIndexed { idx, line ->
                    div {
                        key = "err-$idx"
                        +line
                    }
                }
            }
        }

        // Sub-tabs
        div {
            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
            listOf(
                OpenId4VpResultTab.DECODED to "Decoded Credentials",
                OpenId4VpResultTab.RAW_ARTIFACTS to "Raw Response & Artifacts",
            ).forEach { (tab, text) ->
                val active = activeTab == tab
                button {
                    key = tab.name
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
            OpenId4VpResultTab.DECODED -> {
                if (result.verifiedPresentations.isEmpty()) {
                    p {
                        css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                        +"No decoded credentials in this response."
                    }
                } else {
                    result.verifiedPresentations.forEachIndexed { idx, credRes ->
                        val vp = credRes.presentation
                        div {
                            key = "$idx-${credRes.credentialQueryId}"
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(if (credRes.claimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400))
                                borderRadius = 12.px
                                padding = 16.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 12.px
                            }

                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                div {
                                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                    span {
                                        css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                        +"Query '${credRes.credentialQueryId}'"
                                    }
                                    badgeChip(credRes.format, "#1e3a8a", "#93c5fd")
                                    badgeChip(
                                        if (credRes.keyBound) "Key-Bound" else "Keyless",
                                        if (credRes.keyBound) "#064e3b" else "#451a03",
                                        if (credRes.keyBound) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400,
                                    )
                                    if (credRes.zkpUsed) {
                                        badgeChip("ZKP: ${credRes.zkSystemSpecId ?: "Longfellow"}", "#4c1d95", "#ddd6fe")
                                    }
                                }

                                if (vp is MdocVerifiedPresentation && credRes.rawEncodedPresentation.isNotEmpty()) {
                                    button {
                                        css {
                                            padding = Padding(4.px, 10.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.SKY_400)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            val hex = credRes.rawEncodedPresentation.fromBase64Url().toHex()
                                            window.localStorage.setItem("pending_mdoc_hex", hex)
                                            lastPendingHexRef.current = hex
                                            pendingTimerRef.current?.let { window.clearTimeout(it) }
                                            pendingTimerRef.current = window.setTimeout({
                                                if (window.localStorage.getItem("pending_mdoc_hex") == hex) {
                                                    window.localStorage.removeItem("pending_mdoc_hex")
                                                }
                                            }, 15_000)
                                            openExternalVerifierTool("/mdocDeviceResponse")
                                        }
                                        +"Inspect in mdoc Viewer ↗"
                                    }
                                }
                            }

                            renderTrustBadge(
                                trust = credRes.trustResult,
                                hasTrustedIssuers = props.hasTrustedIssuers,
                                onOpenTrustedIssuers = props.onOpenTrustedIssuers,
                                trustAllowed = credRes.claimsVerified,
                            )

                            val expectedUpdateSuffix = vp.expectedUpdate?.let { " • expectedUpdate=${formatInstant(it)}" }.orEmpty()
                            when (vp) {
                                is MdocVerifiedPresentation -> {
                                    div {
                                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); fontFamily = FontFamily.monospace }
                                        +"docType=${vp.docType} • signed=${formatInstant(vp.signedAt)} • valid=${formatInstant(vp.validFrom)} → ${formatInstant(vp.validUntil)}$expectedUpdateSuffix"
                                    }
                                    if (vp.issuerSignedClaims.isNotEmpty()) {
                                        renderMdocClaimsTable("Issuer-Signed Claims", vp.issuerSignedClaims)
                                    }
                                    if (vp.deviceSignedClaims.isNotEmpty()) {
                                        renderMdocClaimsTable("Device-Signed Claims", vp.deviceSignedClaims)
                                    }
                                }
                                is JsonVerifiedPresentation -> {
                                    div {
                                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); fontFamily = FontFamily.monospace }
                                        +"vct=${vp.vct} • signed=${formatInstant(vp.signedAt)} • valid=${formatInstant(vp.validFrom)} → ${formatInstant(vp.validUntil)}$expectedUpdateSuffix"
                                    }
                                    if (vp.issuerSignedClaims.isNotEmpty()) {
                                        table {
                                            css { width = 100.pct; borderCollapse = BorderCollapse.collapse; fontSize = 12.px }
                                            thead {
                                                tr {
                                                    th { css { textAlign = TextAlign.start; padding = 6.px; color = Color(VerifierColors.SLATE_400); borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)) }; +"Claim Path" }
                                                    th { css { textAlign = TextAlign.start; padding = 6.px; color = Color(VerifierColors.SLATE_400); borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)) }; +"Value" }
                                                }
                                            }
                                            tbody {
                                                vp.issuerSignedClaims.forEachIndexed { cIdx, claim ->
                                                    val rawPrimStr = (claim.value as? JsonPrimitive)?.takeIf { it.isString }?.content
                                                    val leafPathName = (claim.claimPath.lastOrNull() as? JsonPrimitive)
                                                        ?.takeIf { it.isString }
                                                        ?.content
                                                        ?.lowercase()
                                                    val isPictureCandidate = rawPrimStr != null && (
                                                        claim.attribute?.type == DocumentAttributeType.Picture ||
                                                            leafPathName in IMAGE_CLAIM_LEAF_NAMES ||
                                                            rawPrimStr.trimStart().startsWith("data:image/", ignoreCase = true)
                                                        )
                                                    val safeImageDataUri = if (isPictureCandidate) {
                                                        decodeSafeRasterImageDataUri(rawPrimStr!!)
                                                    } else {
                                                        null
                                                    }
                                                    tr {
                                                        key = "jc-$cIdx"
                                                        td {
                                                            css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                                                            +claim.claimPath.joinToString(".") { it.toString().trim('"') }
                                                        }
                                                        td {
                                                            css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                                                            if (safeImageDataUri != null) {
                                                                img {
                                                                    src = safeImageDataUri
                                                                    alt = leafPathName ?: "portrait"
                                                                    css {
                                                                        maxWidth = 120.px
                                                                        maxHeight = 140.px
                                                                        borderRadius = 6.px
                                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                                    }
                                                                }
                                                            } else {
                                                                +claim.render(TimeZone.UTC)
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    val cardKey = "$idx-${credRes.credentialQueryId}"
                                    val isSdExpanded = cardKey in expandedSdJwtCards
                                    if (credRes.rawEncodedPresentation.isNotEmpty()) {
                                        button {
                                            css {
                                                alignSelf = web.cssom.AlignSelf.flexStart
                                                padding = Padding(4.px, 10.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                background = Color(VerifierColors.SLATE_900)
                                                color = Color(VerifierColors.SKY_400)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                if (isSdExpanded) {
                                                    expandedSdJwtCards = expandedSdJwtCards - cardKey
                                                } else {
                                                    expandedSdJwtCards = expandedSdJwtCards + cardKey
                                                    if (cardKey !in parsedSdJwtCache) {
                                                        val raw = credRes.rawEncodedPresentation
                                                        mainScope.launch {
                                                            val pair = try {
                                                                if (vp.keyBound) {
                                                                    val kb = try {
                                                                        SdJwtKb.fromCompactSerialization(raw)
                                                                    } catch (e: CancellationException) {
                                                                        throw e
                                                                    } catch (e: Error) {
                                                                        throw e
                                                                    } catch (_: Exception) {
                                                                        null
                                                                    }
                                                                    if (kb != null) {
                                                                        kb.sdJwt to kb
                                                                    } else {
                                                                        SdJwt.fromCompactSerialization(raw) to null
                                                                    }
                                                                } else {
                                                                    SdJwt.fromCompactSerialization(raw) to null
                                                                }
                                                            } catch (e: CancellationException) {
                                                                throw e
                                                            } catch (e: Error) {
                                                                throw e
                                                            } catch (_: Exception) {
                                                                null
                                                            }
                                                            if (pair != null) {
                                                                parsedSdJwtCache = parsedSdJwtCache + (cardKey to pair)
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            +if (isSdExpanded) "Hide Raw SD-JWT Inspector" else "Inspect Disclosed SD-JWT"
                                        }
                                        if (isSdExpanded) {
                                            val parsed = parsedSdJwtCache[cardKey]
                                            if (parsed != null) {
                                                div {
                                                    css {
                                                        background = Color(VerifierColors.SLATE_950)
                                                        borderRadius = 8.px
                                                        padding = 10.px
                                                    }
                                                    renderSdJwtDetails(
                                                        sdjwt = parsed.first,
                                                        parsedSdJwtKb = parsed.second,
                                                        isPayloadVerified = credRes.claimsVerified,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if (credRes.transactionResults.isNotEmpty()) {
                                div {
                                    css {
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        borderRadius = 8.px
                                        padding = 8.px
                                        display = Display.flex
                                        flexDirection = FlexDirection.column
                                        gap = 4.px
                                    }
                                    span { css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.EMERALD_400) }; +"Transaction Data Verification" }
                                    credRes.transactionResults.forEach { txRes ->
                                        div {
                                            key = txRes.displayName
                                            css {
                                                fontSize = 11.px
                                                color = Color(if (txRes.verified) VerifierColors.SLATE_300 else "#fecaca")
                                            }
                                            +"• ${txRes.displayName}: ${txRes.summary}"
                                        }
                                    }
                                }
                            }

                            vp.revocationStatus?.let { rs ->
                                renderRevocationStatusSection(rs)
                            }

                            vp.documentSignerCertChain?.let { chain ->
                                renderCertChainSection(
                                    title = "Document Signer Certificate Chain",
                                    certChain = chain,
                                    checkTime = result.checkedAt,
                                    onOpenX509Inspector = props.onOpenX509Inspector,
                                )
                            }
                        }
                    }
                }
            }
            OpenId4VpResultTab.RAW_ARTIFACTS -> {
                fun ChildrenBuilder.renderArtifactCard(
                    keyId: String,
                    title: String,
                    value: String,
                    maxHeightPx: Int,
                ) {
                    div {
                        key = keyId
                        css {
                            background = Color(VerifierColors.SLATE_800)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 10.px
                            padding = 12.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 8.px
                        }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 8.px }
                            span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }; +title }
                            button {
                                css {
                                    padding = Padding(4.px, 10.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.SKY_400)
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    window.navigator.clipboard.writeText(value)
                                    copiedKey = keyId
                                    window.setTimeout({ copiedKey = null }, 1500)
                                }
                                +if (copiedKey == keyId) "Copied!" else "Copy"
                            }
                        }
                        pre {
                            css {
                                margin = 0.px
                                padding = 10.px
                                background = Color(VerifierColors.SLATE_950)
                                borderRadius = 8.px
                                maxHeight = maxHeightPx.px
                                overflowY = Auto.auto
                                fontSize = 11.px
                                fontFamily = FontFamily.monospace
                                color = Color(VerifierColors.SLATE_300)
                                wordBreak = WordBreak.breakAll
                                whiteSpace = WhiteSpace.preWrap
                            }
                            +value
                        }
                    }
                }

                renderArtifactCard(
                    keyId = "raw-response",
                    title = "Raw Wallet Response Envelope",
                    value = result.rawResponseText,
                    maxHeightPx = 280,
                )
                result.decryptedPayloadText?.let { decrypted ->
                    renderArtifactCard(
                        keyId = "decrypted-jwe-payload",
                        title = "Decrypted JWE Payload JSON",
                        value = decrypted,
                        maxHeightPx = 280,
                    )
                }
                result.sessionTranscriptHex?.let { hex ->
                    renderArtifactCard(
                        keyId = "session-transcript",
                        title = "Computed SessionTranscript CBOR Hex",
                        value = hex,
                        maxHeightPx = 160,
                    )
                }
                result.negotiationTrace?.let { trace ->
                    val traceText = buildString {
                        appendLine("Request Passing Mode: ${trace.requestPassingMode}")
                        appendLine("wallet_nonce: ${trace.walletNonce ?: "<none>"}")
                        if (trace.events.isNotEmpty()) {
                            appendLine()
                            appendLine("Events:")
                            trace.events.forEach { ev -> appendLine("- $ev") }
                        }
                    }.trimEnd()
                    renderArtifactCard(
                        keyId = "negotiation-trace",
                        title = "request_uri POST Negotiation Trace",
                        value = traceText,
                        maxHeightPx = 220,
                    )
                    val metaText = trace.walletMetadataPretty ?: trace.walletMetadataRaw
                    if (!metaText.isNullOrBlank()) {
                        renderArtifactCard(
                            keyId = "wallet-metadata",
                            title = "Wallet Metadata (wallet_metadata)",
                            value = metaText,
                            maxHeightPx = 260,
                        )
                    }
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderRevocationStatusSection(revocationStatus: RevocationStatus) {
    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 8.px
            padding = 8.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 4.px
        }
        span {
            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
            +"Revocation / Status Reference"
        }
        when (revocationStatus) {
            is RevocationStatus.StatusList -> {
                span {
                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                    +"Token Status List • idx=${revocationStatus.idx} • uri=${revocationStatus.uri}"
                }
                revocationStatus.certificate?.let { cert ->
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Embedded status signing certificate: ${cert.subject.commonName ?: cert.subject.name}"
                    }
                }
                span {
                    css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                    +"Status list is not fetched live in-browser."
                }
            }
            is RevocationStatus.IdentifierList -> {
                span {
                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                    +"ISO Identifier List • id=${revocationStatus.id.toByteArray().toHex()} • uri=${revocationStatus.uri}"
                }
                revocationStatus.certificate?.let { cert ->
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Embedded status signing certificate: ${cert.subject.commonName ?: cert.subject.name}"
                    }
                }
                span {
                    css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                    +"Identifier list is not fetched live in-browser."
                }
            }
            is RevocationStatus.Unknown -> {
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                    +"Unrecognized revocation status structure present in credential."
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderMdocClaimsTable(
    heading: String,
    claims: List<org.multipaz.claim.MdocClaim>,
) {
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
        span { css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }; +heading }
        table {
            css { width = 100.pct; borderCollapse = BorderCollapse.collapse; fontSize = 12.px }
            thead {
                tr {
                    th { css { textAlign = TextAlign.start; padding = 6.px; color = Color(VerifierColors.SLATE_400); borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)) }; +"Namespace / Element" }
                    th { css { textAlign = TextAlign.start; padding = 6.px; color = Color(VerifierColors.SLATE_400); borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)) }; +"Value" }
                }
            }
            tbody {
                claims.forEachIndexed { cIdx, claim ->
                    val bstr = claim.value as? Bstr
                    val imgMime = bstr?.let { detectImageMime(it.value) }
                    tr {
                        key = "$heading-$cIdx"
                        td {
                            css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)); fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                            +"${claim.namespaceName} / ${claim.dataElementName}"
                        }
                        td {
                            css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)); color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                            if (imgMime != null) {
                                img {
                                    src = "data:$imgMime;base64,${bstr.value.toBase64()}"
                                    alt = claim.dataElementName
                                    css {
                                        maxWidth = 120.px
                                        maxHeight = 140.px
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    }
                                }
                            } else {
                                +claim.render(TimeZone.UTC)
                            }
                        }
                    }
                }
            }
        }
    }
}
