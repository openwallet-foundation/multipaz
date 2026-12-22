@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.renderSdJwtDetails
import org.multipaz.tools.frontend.verifier.LiveRevocationCheckState
import org.multipaz.tools.frontend.verifier.RevocationArtifactReference
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.VerifierRuntime
import org.multipaz.tools.frontend.verifier.badgeChip
import org.multipaz.tools.frontend.verifier.collectRevocationArtifactsForDisplay
import org.multipaz.tools.frontend.verifier.decodeSafeRasterImageDataUri
import org.multipaz.tools.frontend.verifier.detectImageMime
import org.multipaz.tools.frontend.verifier.extractTrustedIssuerAggregationUri
import org.multipaz.tools.frontend.verifier.formatInstant
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import org.multipaz.tools.frontend.verifier.renderCertChainSection
import org.multipaz.tools.frontend.verifier.renderRevocationArtifactsDiagnosticSection
import org.multipaz.tools.frontend.verifier.renderRevocationArtifactsRawSection
import org.multipaz.tools.frontend.verifier.renderRevocationStatusSection
import org.multipaz.tools.frontend.verifier.renderTrustBadge
import org.multipaz.tools.frontend.verifier.revocationStatusEmbeddedCerts
import org.multipaz.tools.frontend.verifier.revocationStatusUris
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toHex
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import kotlin.time.Clock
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
import web.cssom.OverflowWrap
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.pct
import web.cssom.px

external interface OpenId4VpResultViewerPanelProps : Props {
    var result: OpenId4VpVerificationResult?
    var runtime: VerifierRuntime?
    var trustEntriesVersion: Int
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

internal data class OpenId4VpBannerStyle(
    val background: String,
    val foreground: String,
    val label: String,
)

/**
 * Resolves the top summary banner styling for an OpenID4VP verification result using live
 * dynamic trust evaluations and live revocation checks.
 */
internal fun resolveOpenId4VpBannerStyle(
    result: OpenId4VpVerificationResult,
    dynamicTrustResults: Map<String, TrustResult>,
    revocationStates: Map<String, LiveRevocationCheckState>,
    hasTrustedIssuers: Boolean,
    trustEvalReady: Boolean,
): OpenId4VpBannerStyle {
    val hasAnyTrustedRevoked = result.verifiedPresentations.indices.any { idx ->
        val credRes = result.verifiedPresentations[idx]
        val cardKey = "$idx-${credRes.credentialQueryId}"
        val revRes = revocationStates[cardKey]?.result
        revRes != null && revRes.isTrusted && revRes.state == RevocationCheckState.INVALID
    }
    val hasAnyTrustedSuspended = result.verifiedPresentations.indices.any { idx ->
        val credRes = result.verifiedPresentations[idx]
        val cardKey = "$idx-${credRes.credentialQueryId}"
        val revRes = revocationStates[cardKey]?.result
        revRes != null && revRes.isTrusted && revRes.state == RevocationCheckState.SUSPENDED
    }
    val effectiveAllTrustedNonTest = trustEvalReady &&
        result.verifiedPresentations.isNotEmpty() &&
        result.verifiedPresentations.withIndex().all { (idx, credRes) ->
            val cardKey = "$idx-${credRes.credentialQueryId}"
            val tr = dynamicTrustResults[cardKey] ?: credRes.trustResult
            credRes.claimsVerified && tr != null && tr.isTrusted && tr.trustPoints.none { it.metadata.testOnly }
        }

    return when {
        result.status == OpenId4VpVerificationStatus.WALLET_ERROR ->
            OpenId4VpBannerStyle("#78350f", VerifierColors.AMBER_400, "WALLET ERROR")
        result.status == OpenId4VpVerificationStatus.FAILED ->
            OpenId4VpBannerStyle("#7f1d1d", "#fecaca", "VERIFICATION FAILED")
        hasAnyTrustedRevoked ->
            OpenId4VpBannerStyle("#7f1d1d", "#fecaca", "CREDENTIAL REVOKED")
        hasAnyTrustedSuspended ->
            OpenId4VpBannerStyle("#78350f", VerifierColors.AMBER_400, "CREDENTIAL SUSPENDED")
        effectiveAllTrustedNonTest && hasTrustedIssuers ->
            OpenId4VpBannerStyle("#064e3b", VerifierColors.EMERALD_400, "VERIFIED")
        else ->
            OpenId4VpBannerStyle("#78350f", VerifierColors.AMBER_400, "VERIFIED • CHECK TRUST")
    }
}

val OpenId4VpResultViewerPanel: FC<OpenId4VpResultViewerPanelProps> = FC { props ->
    var activeTab by useState(OpenId4VpResultTab.DECODED)
    var copiedKey by useState<String?>(null)
    var expandedSdJwtCards by useState<Set<String>>(emptySet())
    var parsedSdJwtCache by useState<Map<String, Pair<SdJwt, SdJwtKb?>>>(emptyMap())
    var dynamicTrustResults by useState<Map<String, TrustResult>>(emptyMap())
    var trustEvalDone by useState(false)
    var revocationStates by useState<Map<String, LiveRevocationCheckState>>(emptyMap())

    val pendingTimerRef = useRef<Int>(null)
    val lastPendingHexRef = useRef<String>(null)
    val revGenRef = useRef(0)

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

    useEffectWithCleanup(result, props.runtime, props.trustEntriesVersion) {
        val gen = (revGenRef.current ?: 0) + 1
        revGenRef.current = gen
        revocationStates = emptyMap()
        dynamicTrustResults = emptyMap()
        trustEvalDone = false
        val rt = props.runtime
        val curResult = result
        if (curResult == null || rt == null) {
            trustEvalDone = true
            return@useEffectWithCleanup
        }
        val allowLiveRevocation =
            curResult.status == OpenId4VpVerificationStatus.VERIFIED ||
                curResult.status == OpenId4VpVerificationStatus.WARNING
        val job = mainScope.launch {
            val evaluatedTrusts = linkedMapOf<String, TrustResult>()
            curResult.verifiedPresentations.forEachIndexed { idx, credRes ->
                if (!isActive || revGenRef.current != gen) return@launch
                val cardKey = "$idx-${credRes.credentialQueryId}"
                val vp = credRes.presentation
                val presentedDocType = when (vp) {
                    is MdocVerifiedPresentation -> vp.docType
                    is JsonVerifiedPresentation -> vp.vct
                }
                val refreshedTrust = vp.documentSignerCertChain?.let { chain ->
                    try {
                        rt.trustManager.verify(
                            chain = chain.certificates,
                            atTime = curResult.checkedAt,
                            docType = presentedDocType,
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Exception) {
                        TrustResult(isTrusted = false, error = e)
                    }
                }
                if (refreshedTrust != null) {
                    evaluatedTrusts[cardKey] = refreshedTrust
                }
            }
            if (!isActive || revGenRef.current != gen) return@launch
            dynamicTrustResults = evaluatedTrusts
            trustEvalDone = true

            if (!allowLiveRevocation) return@launch
            curResult.verifiedPresentations.forEachIndexed { idx, credRes ->
                if (!isActive || revGenRef.current != gen) return@launch
                val vp = credRes.presentation
                val rs = vp.revocationStatus ?: return@forEachIndexed
                if (!credRes.claimsVerified) return@forEachIndexed
                val cardKey = "$idx-${credRes.credentialQueryId}"
                val effectiveTrust = evaluatedTrusts[cardKey] ?: credRes.trustResult
                val issuerAggUri = extractTrustedIssuerAggregationUri(effectiveTrust)
                revocationStates = revocationStates + (
                    cardKey to LiveRevocationCheckState(
                        isLoading = true,
                        issuerAggregationUri = issuerAggUri,
                    )
                )
                val checkRes = try {
                    rt.checkRevocation(
                        revocationStatus = rs,
                        trustResult = effectiveTrust,
                        preferJwt = vp is JsonVerifiedPresentation,
                        bypassCache = false,
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (e: Throwable) {
                    if (!isActive || revGenRef.current != gen) return@launch
                    val captured = rt.collectCapturedArtifacts(
                        revocationStatus = rs,
                        issuerAggregationUri = issuerAggUri,
                    )
                    revocationStates = revocationStates + (
                        cardKey to LiveRevocationCheckState(
                            isLoading = false,
                            checkedAt = Clock.System.now(),
                            issuerAggregationUri = issuerAggUri,
                            errorMessage = e.message ?: e.toString(),
                            fetchedArtifacts = captured,
                        )
                    )
                    return@forEachIndexed
                }
                if (!isActive || revGenRef.current != gen) return@launch
                val captured = rt.collectCapturedArtifacts(
                    revocationStatus = rs,
                    issuerAggregationUri = issuerAggUri,
                    checkResult = checkRes,
                )
                revocationStates = revocationStates + (
                    cardKey to LiveRevocationCheckState(
                        isLoading = false,
                        result = checkRes,
                        checkedAt = Clock.System.now(),
                        issuerAggregationUri = issuerAggUri,
                        fetchedArtifacts = captured,
                    )
                )
            }
        }
        onCleanup {
            job.cancel()
        }
    }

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

    fun triggerRevocationRefresh(
        cardKey: String,
        revStatus: RevocationStatus,
        effectiveTrust: TrustResult?,
        preferJwt: Boolean,
        bypassCache: Boolean,
    ) {
        val rt = props.runtime ?: return
        val gen = revGenRef.current ?: 0
        val prev = revocationStates[cardKey] ?: LiveRevocationCheckState()
        val issuerAggUri = extractTrustedIssuerAggregationUri(effectiveTrust) ?: prev.issuerAggregationUri
        revocationStates = revocationStates + (
            cardKey to prev.copy(
                isLoading = true,
                issuerAggregationUri = issuerAggUri,
                errorMessage = null,
            )
        )
        mainScope.launch {
            val checkRes = try {
                rt.checkRevocation(
                    revocationStatus = revStatus,
                    trustResult = effectiveTrust,
                    preferJwt = preferJwt,
                    bypassCache = bypassCache,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                if (revGenRef.current == gen) {
                    val cur = revocationStates[cardKey] ?: prev
                    val captured = rt.collectCapturedArtifacts(
                        revocationStatus = revStatus,
                        issuerAggregationUri = issuerAggUri,
                        prevState = cur,
                    )
                    revocationStates = revocationStates + (
                        cardKey to cur.copy(
                            isLoading = false,
                            checkedAt = Clock.System.now(),
                            issuerAggregationUri = issuerAggUri,
                            errorMessage = e.message ?: e.toString(),
                            fetchedArtifacts = captured,
                        )
                    )
                }
                return@launch
            }
            if (revGenRef.current == gen) {
                val cur = revocationStates[cardKey] ?: prev
                val captured = rt.collectCapturedArtifacts(
                    revocationStatus = revStatus,
                    issuerAggregationUri = issuerAggUri,
                    prevState = cur,
                    checkResult = checkRes,
                )
                revocationStates = revocationStates + (
                    cardKey to cur.copy(
                        isLoading = false,
                        result = checkRes,
                        checkedAt = Clock.System.now(),
                        issuerAggregationUri = issuerAggUri,
                        errorMessage = null,
                        fetchedArtifacts = captured,
                    )
                )
            }
        }
    }

    fun triggerAggregationPrefetch(
        cardKey: String,
        aggregationUri: String,
        effectiveTrust: TrustResult?,
        preferJwt: Boolean,
    ) {
        val rt = props.runtime ?: return
        val gen = revGenRef.current ?: 0
        val prev = revocationStates[cardKey] ?: LiveRevocationCheckState()
        revocationStates = revocationStates + (
            cardKey to prev.copy(
                aggregationPrefetching = true,
                aggregationResult = null,
            )
        )
        mainScope.launch {
            val aggRes = rt.prefetchRevocationAggregation(
                aggregationUri = aggregationUri,
                trustResult = effectiveTrust,
                preferJwt = preferJwt,
                bypassCache = true,
            )
            if (revGenRef.current == gen) {
                val cur = revocationStates[cardKey] ?: prev
                val captured = rt.collectCapturedArtifacts(
                    issuerAggregationUri = aggregationUri,
                    prevState = cur,
                    aggregationResult = aggRes,
                )
                revocationStates = revocationStates + (
                    cardKey to cur.copy(
                        aggregationPrefetching = false,
                        aggregationResult = aggRes,
                        fetchedArtifacts = captured,
                    )
                )
            }
        }
    }

    val (statusBg, statusFg, statusLabel) = resolveOpenId4VpBannerStyle(
        result = result,
        dynamicTrustResults = dynamicTrustResults,
        revocationStates = revocationStates,
        hasTrustedIssuers = props.hasTrustedIssuers,
        trustEvalReady = trustEvalDone || props.runtime == null,
    )

    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 14.px
            padding = 18.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 14.px
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 12.px
            }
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
                            badgeChip("JWE Decrypted (${result.encryptionSummary ?: "JWE"})", "#064e3b", VerifierColors.EMERALD_400)
                        } else {
                            badgeChip("JWE Decryption Failed (${result.encryptionSummary ?: "JWE"})", "#7f1d1d", "#fecaca")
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
                                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                                    padding = 12.px
                                }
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

                            val cardKey = "$idx-${credRes.credentialQueryId}"
                            val effectiveTrust = dynamicTrustResults[cardKey] ?: credRes.trustResult
                            renderTrustBadge(
                                trust = effectiveTrust,
                                hasTrustedIssuers = props.hasTrustedIssuers,
                                onOpenTrustedIssuers = props.onOpenTrustedIssuers,
                                trustAllowed = credRes.claimsVerified,
                            )

                            val expectedUpdateSuffix = vp.expectedUpdate?.let { " • expectedUpdate=${formatInstant(it)}" }.orEmpty()
                            when (vp) {
                                is MdocVerifiedPresentation -> {
                                    div {
                                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); fontFamily = FontFamily.monospace; overflowWrap = OverflowWrap.anywhere }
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
                                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); fontFamily = FontFamily.monospace; overflowWrap = OverflowWrap.anywhere }
                                        +"vct=${vp.vct} • signed=${formatInstant(vp.signedAt)} • valid=${formatInstant(vp.validFrom)} → ${formatInstant(vp.validUntil)}$expectedUpdateSuffix"
                                    }
                                    if (vp.issuerSignedClaims.isNotEmpty()) {
                                        div {
                                            css { width = 100.pct; overflowX = Auto.auto }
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
                                                                css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); overflowWrap = OverflowWrap.anywhere }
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
                                val liveAllowed = credRes.claimsVerified &&
                                    (result.status == OpenId4VpVerificationStatus.VERIFIED ||
                                        result.status == OpenId4VpVerificationStatus.WARNING) &&
                                    props.runtime != null
                                val revCardKey = "$idx-${credRes.credentialQueryId}"
                                val effectiveTrust = dynamicTrustResults[revCardKey] ?: credRes.trustResult
                                renderRevocationStatusSection(
                                    revocationStatus = rs,
                                    liveState = revocationStates[revCardKey],
                                    onRefresh = if (liveAllowed) {
                                        { bypassCache ->
                                            triggerRevocationRefresh(
                                                cardKey = revCardKey,
                                                revStatus = rs,
                                                effectiveTrust = effectiveTrust,
                                                preferJwt = vp is JsonVerifiedPresentation,
                                                bypassCache = bypassCache,
                                            )
                                        }
                                    } else {
                                        null
                                    },
                                    onPrefetchAggregation = if (liveAllowed) {
                                        { aggUri ->
                                            triggerAggregationPrefetch(
                                                cardKey = revCardKey,
                                                aggregationUri = aggUri,
                                                effectiveTrust = effectiveTrust,
                                                preferJwt = vp is JsonVerifiedPresentation,
                                            )
                                        }
                                    } else {
                                        null
                                    },
                                )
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
                                    try {
                                        window.navigator.clipboard.writeText(value)
                                    } catch (_: Throwable) {
                                        // Headless DOM environments without Clipboard API ignore copy failures.
                                    }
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
                val revReferences = result.verifiedPresentations.mapIndexedNotNull { idx, credRes ->
                    val vp = credRes.presentation
                    val rs = vp.revocationStatus
                    val cardKey = "$idx-${credRes.credentialQueryId}"
                    val state = revocationStates[cardKey]
                    if (rs != null || state != null) {
                        val docTitle = when (vp) {
                            is MdocVerifiedPresentation -> vp.docType
                            is JsonVerifiedPresentation -> vp.vct
                        }
                        val statusUris = revocationStatusUris(rs)
                        val embeddedCerts = revocationStatusEmbeddedCerts(rs)
                        RevocationArtifactReference(
                            sourceLabel = "Credential #${idx + 1} ($docTitle)",
                            statusUri = statusUris.firstOrNull(),
                            additionalStatusUris = statusUris.drop(1),
                            aggregationUri = state?.result?.aggregationUri ?: state?.issuerAggregationUri,
                            prefetchedListUris = state?.aggregationResult?.listUris.orEmpty(),
                            embeddedCertificate = embeddedCerts.firstOrNull(),
                            additionalEmbeddedCertificates = embeddedCerts.drop(1),
                            liveState = state,
                        )
                    } else {
                        null
                    }
                }
                val revCollection = collectRevocationArtifactsForDisplay(
                    references = revReferences,
                    store = props.runtime?.revocationArtifactStore,
                )
                renderRevocationArtifactsDiagnosticSection(
                    collection = revCollection,
                    onOpenX509Inspector = props.onOpenX509Inspector,
                )
                renderRevocationArtifactsRawSection(
                    collection = revCollection,
                    copiedKey = copiedKey,
                    onCopy = { keyId, value ->
                        try {
                            window.navigator.clipboard.writeText(value)
                        } catch (_: Throwable) {
                            // Headless DOM environments without Clipboard API ignore copy failures.
                        }
                        copiedKey = keyId
                        window.setTimeout({ copiedKey = null }, 1500)
                    },
                    onOpenInspector = { path -> openExternalVerifierTool(path) },
                    onOpenX509Inspector = props.onOpenX509Inspector,
                )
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
        div {
            css { width = 100.pct; overflowX = Auto.auto }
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
                        val imgBstr = (claim.value as? Bstr)?.value
                        val imgMime = imgBstr?.let { detectImageMime(it.toByteArray()) }
                        tr {
                            key = "$heading-$cIdx"
                            td {
                                css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)); fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); overflowWrap = OverflowWrap.anywhere }
                                +"${claim.namespaceName} / ${claim.dataElementName}"
                            }
                            td {
                                css { padding = 6.px; borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)); color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                                if (imgMime != null && imgBstr != null) {
                                    img {
                                        src = "data:$imgMime;base64,${imgBstr.toBase64()}"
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
}
