@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import csstype.PropertiesBuilder
import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.QrCodeSvg
import org.multipaz.tools.frontend.verifier.buildX509InspectorPath
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.table
import react.dom.html.ReactHTML.tbody
import react.dom.html.ReactHTML.td
import react.dom.html.ReactHTML.th
import react.dom.html.ReactHTML.thead
import react.dom.html.ReactHTML.tr
import react.useEffect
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
import web.cssom.GridTemplateColumns
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.TextAlign
import web.cssom.TextDecoration
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.em
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType
import web.url.URL
import kotlin.js.Promise
import kotlin.time.Clock
import kotlin.time.Instant

private fun toLocalIssuerPath(url: String): String = try {
    val parsed = URL(url)
    parsed.pathname + parsed.search
} catch (_: Throwable) {
    url
}

private fun encodeUriComponent(s: String): String = js("encodeURIComponent(s)") as String

private fun copyToClipboard(text: String, onDone: () -> Unit) {
    try {
        window.navigator.clipboard.writeText(text).asDynamic().then({ onDone() })
    } catch (_: Throwable) {
    }
}

private fun formatEpochDate(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')}"
}

private fun formatEpochDateTime(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')} " +
        "${dt.hour.toString().padStart(2, '0')}:${dt.minute.toString().padStart(2, '0')} UTC"
}

private fun computeAgeLabel(birthDateIso: String): String? = try {
    val dob = LocalDate.parse(birthDateIso)
    val today = Clock.System.now().toLocalDateTime(TimeZone.UTC).date
    "Age ${dob.yearsUntil(today)}"
} catch (_: IllegalArgumentException) {
    null
}

private val VALID_FLOW_TABS = setOf("auth_code", "preauth", "mpzpass")

internal fun readIssuerConfigIdFromUrl(href: String = window.location.href): String? {
    val params = URL(href).searchParams
    return params.get("config_id")?.takeIf { it.isNotBlank() }
}

internal fun readIssuerFlowTabFromUrl(href: String = window.location.href): String {
    val params = URL(href).searchParams
    return params.get("tab")?.takeIf { it in VALID_FLOW_TABS } ?: "auth_code"
}

internal fun buildIssuerRouteUrl(configId: String?, flowTab: String = "auth_code"): String {
    if (configId.isNullOrBlank()) return "/issuer"
    val base = "/issuer?config_id=${encodeUriComponent(configId)}"
    return if (flowTab in VALID_FLOW_TABS && flowTab != "auth_code") {
        "$base&tab=${encodeUriComponent(flowTab)}"
    } else {
        base
    }
}

private fun invokeDcApiOffer(offerJson: String, onResult: (String?) -> Unit) {
    val hasDcApi = js("typeof navigator !== 'undefined' && !!navigator.credentials && typeof navigator.credentials.create === 'function'") as Boolean
    if (!hasDcApi) {
        onResult("W3C Digital Credentials API (navigator.credentials.create) is not available in this browser.")
        return
    }
    mainScope.launch {
        try {
            val parsedData = js("JSON.parse(offerJson)")
            val request: dynamic = js("({})")
            request.protocol = "openid4vci-v1"
            request.data = parsedData
            val digital: dynamic = js("({})")
            digital.requests = arrayOf(request)
            val options: dynamic = js("({})")
            options.digital = digital
            window.navigator.asDynamic().credentials.create(options).unsafeCast<Promise<dynamic>>().await()
            onResult(null)
        } catch (e: Throwable) {
            onResult(e.message ?: "Digital Credentials API request failed.")
        }
    }
}

private val OFFER_SCHEME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]{1,63}$")
private val FORBIDDEN_OFFER_SCHEMES = setOf("javascript", "data", "vbscript", "file", "blob")

/**
 * Validates and normalizes an OpenID4VCI credential offer URI scheme matching the server's
 * `validateOfferScheme` rules. Returns `(safeScheme, isValid)`.
 */
internal fun sanitizeOfferScheme(raw: String): Pair<String, Boolean> {
    val cleaned = raw.trim().removeSuffix("://").removeSuffix(":")
    if (cleaned.isEmpty()) return "openid-credential-offer" to true
    val valid = OFFER_SCHEME_REGEX.matches(cleaned) && cleaned.lowercase() !in FORBIDDEN_OFFER_SCHEMES
    return if (valid) cleaned to true else "openid-credential-offer" to false
}

private fun formatMpzPassByteSize(bytes: Int): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> {
        val tenths = (bytes * 10 + 512) / 1024
        "${tenths / 10}.${tenths % 10} kB"
    }
    else -> {
        val tenths = (bytes * 10 + 512 * 1024) / (1024 * 1024)
        "${tenths / 10}.${tenths % 10} MB"
    }
}

private fun buildAuthCodeOfferJson(issuerUrl: String, configurationId: String): String =
    buildJsonObject {
        put("credential_issuer", issuerUrl)
        putJsonArray("credential_configuration_ids") {
            add(configurationId)
        }
        putJsonObject("grants") {
            putJsonObject("authorization_code") {}
        }
    }.toString()

/**
 * Top-level component for `/issuer` and `/issuer?config_id=<id>`.
 */
val IssuerComponent: FC<Props> = FC {
    var issuerInfo by useState<IssuerInfoDto?>(null)
    var identities by useState<List<IdentitySummaryDto>>(emptyList())
    var loading by useState(true)
    var loadError by useState<String?>(null)
    var walletsExpanded by useState(true)
    var selectedConfigId by useState<String?>(readIssuerConfigIdFromUrl())
    var activeFlowTab by useState(readIssuerFlowTabFromUrl()) // "auth_code", "preauth", or "mpzpass"
    var copyBanner by useState<String?>(null)

    // Offer scheme state
    var schemeChoice by useState("openid-credential-offer")
    var customScheme by useState("")
    var showRawOfferJson by useState(false)
    var dcApiNotice by useState<String?>(null)

    // Proof policy state (shared across Auth Code offer URL and Pre-authorized Offer flow)
    var proofPolicy by useState<ProofPolicyDto?>(null)

    // MpzPass generation state
    var mpzPassOptions by useState<MpzPassOptionsState?>(null)
    var generatingMpzPass by useState(false)
    var mpzPassError by useState<String?>(null)
    var generatedMpzPass by useState<MpzPassGenerateResponseDto?>(null)

    // Pre-authorized / MpzPass shared draft state
    var selectedIdentityId by useState<String?>(null)
    var initialDraft by useState<CredentialClaimsDraft?>(null)
    var currentDraft by useState<CredentialClaimsDraft?>(null)
    var draftLoading by useState(false)
    var txKind by useState("none")
    var txPrompt by useState("Transaction Code")
    var generatingOffer by useState(false)
    var offerError by useState<String?>(null)
    var generatedOffer by useState<PreauthorizedOfferResponseDto?>(null)
    val draftRequestSeqRef = useRef(0)

    fun selectCredential(configId: String?) {
        val nextCfg = issuerInfo?.credentials?.firstOrNull { it.configurationId == configId }
        selectedConfigId = configId
        activeFlowTab = "auth_code"
        proofPolicy = nextCfg?.defaultProofPolicy
        mpzPassOptions = nextCfg?.let { MpzPassOptionsState.defaultFor(it.configurationId, it.keyless) }
        draftRequestSeqRef.current = (draftRequestSeqRef.current ?: 0) + 1
        initialDraft = null
        currentDraft = null
        generatedOffer = null
        offerError = null
        generatedMpzPass = null
        mpzPassError = null
        dcApiNotice = null
        showRawOfferJson = false
        if (window.location.pathname.trimEnd('/') == "/issuer") {
            val target = buildIssuerRouteUrl(configId, "auth_code")
            if (window.location.pathname + window.location.search != target) {
                window.history.pushState(null, "", target)
            }
        }
        window.scrollTo(0.0, 0.0)
    }

    fun selectFlowTab(tabId: String) {
        val normalized = if (tabId in VALID_FLOW_TABS) tabId else "auth_code"
        activeFlowTab = normalized
        dcApiNotice = null
        showRawOfferJson = false
        if (window.location.pathname.trimEnd('/') == "/issuer") {
            val target = buildIssuerRouteUrl(selectedConfigId, normalized)
            if (window.location.pathname + window.location.search != target) {
                window.history.pushState(null, "", target)
            }
        }
    }

    fun flashCopied(label: String) {
        copyBanner = label
        window.setTimeout({ copyBanner = null }, 2000)
    }

    useEffect(Unit) {
        mainScope.launch {
            try {
                loading = true
                loadError = null
                val info = IssuerApiClient.getIssuerInfo()
                val ids = IssuerApiClient.getIdentities()
                issuerInfo = info
                identities = ids
                if (selectedIdentityId == null) {
                    selectedIdentityId = ids.firstOrNull()?.id
                }
            } catch (e: Throwable) {
                loadError = e.message ?: "Failed to load issuer details."
            } finally {
                loading = false
            }
        }
    }

    useEffectWithCleanup(Unit) {
        val onPopState: (org.w3c.dom.events.Event) -> Unit = {
            if (window.location.pathname.trimEnd('/') == "/issuer") {
                selectedConfigId = readIssuerConfigIdFromUrl()
                activeFlowTab = readIssuerFlowTabFromUrl()
                dcApiNotice = null
                showRawOfferJson = false
            }
        }
        window.addEventListener("popstate", onPopState)
        onCleanup {
            window.removeEventListener("popstate", onPopState)
        }
    }

    val activeConfig = issuerInfo?.credentials?.firstOrNull { it.configurationId == selectedConfigId }
    val effectiveProofPolicy = proofPolicy ?: activeConfig?.defaultProofPolicy ?: ProofPolicyDto()
    val proofPolicyRef = useRef<ProofPolicyDto>(null)
    proofPolicyRef.current = effectiveProofPolicy
    val effectiveProofSlug = activeConfig?.let { computeProofProfileSlug(effectiveProofPolicy, it.keyless) }
    val effectiveIssuerUrl = if (issuerInfo == null) {
        ""
    } else if (effectiveProofSlug == null) {
        issuerInfo!!.issuerUrl.trimEnd('/')
    } else {
        "${issuerInfo!!.issuerUrl.trimEnd('/')}/p/$effectiveProofSlug"
    }
    val needsIdentity = activeConfig?.requiresIdentity ?: true
    val activeIdentity = if (needsIdentity) {
        identities.firstOrNull { it.id == selectedIdentityId } ?: identities.firstOrNull()
    } else {
        null
    }
    val matchedDraft = if (activeConfig != null && (!needsIdentity || activeIdentity != null)) {
        currentDraft?.takeIf {
            it.configurationId == activeConfig.configurationId && (!needsIdentity || it.identityId == activeIdentity?.id)
        }
    } else {
        null
    }

    useEffect(activeConfig?.configurationId) {
        proofPolicy = activeConfig?.defaultProofPolicy
        mpzPassOptions = activeConfig?.let { MpzPassOptionsState.defaultFor(it.configurationId, it.keyless) }
        draftRequestSeqRef.current = (draftRequestSeqRef.current ?: 0) + 1
        initialDraft = null
        currentDraft = null
        generatedOffer = null
        offerError = null
        generatedMpzPass = null
        mpzPassError = null
        dcApiNotice = null
        showRawOfferJson = false
    }

    val defaultMpzPassOptions = activeConfig?.let {
        MpzPassOptionsState.defaultFor(it.configurationId, it.keyless)
    } ?: MpzPassOptionsState(keyless = false)
    val effectiveMpzPassOptions = mpzPassOptions ?: defaultMpzPassOptions
    val effectiveTabKeyless = if (activeFlowTab == "mpzpass") {
        effectiveMpzPassOptions.keyless
    } else {
        effectiveProofPolicy.keyless
    }
    val tabDraft = matchedDraft?.let { d ->
        val isMdoc = d.format == "mso_mdoc"
        val nextSupportsKeyAuth = isMdoc && !effectiveTabKeyless
        val nextKeyAuth = if (!nextSupportsKeyAuth) {
            null
        } else {
            d.keyAuthorizations ?: run {
                val knownTxs = issuerInfo?.knownMdocTransactions.orEmpty()
                val namespaces = (listOf("org.iso.transactiondata") + knownTxs.map { it.openId4VpNamespace }).distinct()
                val dataElements = if (d.supportsPortraitEquivalence) {
                    mapOf("org.iso.23220.5.1" to listOf("CHV_1"))
                } else {
                    emptyMap()
                }
                KeyAuthorizationsDto(namespaces = namespaces, dataElements = dataElements)
            }
        }
        d.copy(
            supportsKeyAuthorizations = nextSupportsKeyAuth,
            keyAuthorizations = nextKeyAuth,
        )
    }

    fun applyProofPolicyChange(next: ProofPolicyDto) {
        val cfg = activeConfig ?: return
        proofPolicy = next
        generatedOffer = null
        val cur = matchedDraft
        if (cur != null) {
            val isMdoc = cur.format == "mso_mdoc"
            val nextSupportsKeyAuth = isMdoc && !next.keyless
            val nextKeyAuth = if (!nextSupportsKeyAuth) {
                null
            } else {
                cur.keyAuthorizations ?: run {
                    val knownTxs = issuerInfo?.knownMdocTransactions.orEmpty()
                    val namespaces = (listOf("org.iso.transactiondata") + knownTxs.map { it.openId4VpNamespace }).distinct()
                    val dataElements = if (cur.supportsPortraitEquivalence) {
                        mapOf("org.iso.23220.5.1" to listOf("CHV_1"))
                    } else {
                        emptyMap()
                    }
                    KeyAuthorizationsDto(namespaces = namespaces, dataElements = dataElements)
                }
            }
            currentDraft = cur.copy(
                proofPolicy = next,
                supportsKeyAuthorizations = nextSupportsKeyAuth,
                keyAuthorizations = nextKeyAuth,
            )
        }
    }

    useEffect(activeConfig?.configurationId, activeIdentity?.id, needsIdentity, activeFlowTab) {
        val cfg = activeConfig
        val id = activeIdentity
        val needsDraftTab = activeFlowTab == "preauth" || activeFlowTab == "mpzpass"
        val alreadyLoadedForSelection = cfg != null &&
            initialDraft?.configurationId == cfg.configurationId &&
            (!needsIdentity || initialDraft?.identityId == id?.id)
        if (!needsDraftTab || cfg == null || (needsIdentity && id == null)) {
            draftLoading = false
            return@useEffect
        }
        if (alreadyLoadedForSelection) {
            draftLoading = false
            return@useEffect
        }
        val seq = (draftRequestSeqRef.current ?: 0) + 1
        draftRequestSeqRef.current = seq
        initialDraft = null
        currentDraft = null
        draftLoading = true
        offerError = null
        mpzPassError = null
        mainScope.launch {
            try {
                val d = IssuerApiClient.getDraft(cfg.configurationId, if (needsIdentity) id?.id else null)
                if (draftRequestSeqRef.current == seq) {
                    initialDraft = d
                    val latestPolicy = proofPolicyRef.current ?: cfg.defaultProofPolicy
                    val isMdoc = d.format == "mso_mdoc"
                    val nextSupportsKeyAuth = isMdoc && !latestPolicy.keyless
                    val nextKeyAuth = if (!nextSupportsKeyAuth) {
                        null
                    } else {
                        d.keyAuthorizations ?: run {
                            val knownTxs = issuerInfo?.knownMdocTransactions.orEmpty()
                            val namespaces = (listOf("org.iso.transactiondata") + knownTxs.map { it.openId4VpNamespace }).distinct()
                            val dataElements = if (d.supportsPortraitEquivalence) {
                                mapOf("org.iso.23220.5.1" to listOf("CHV_1"))
                            } else {
                                emptyMap()
                            }
                            KeyAuthorizationsDto(namespaces = namespaces, dataElements = dataElements)
                        }
                    }
                    currentDraft = d.copy(
                        proofPolicy = latestPolicy,
                        supportsKeyAuthorizations = nextSupportsKeyAuth,
                        keyAuthorizations = nextKeyAuth,
                    )
                }
            } catch (e: Throwable) {
                if (draftRequestSeqRef.current == seq) {
                    offerError = e.message ?: "Failed to load credential draft."
                    mpzPassError = e.message ?: "Failed to load credential draft."
                }
            } finally {
                if (draftRequestSeqRef.current == seq) {
                    draftLoading = false
                }
            }
        }
    }

    val (effectiveScheme, customSchemeValid) = if (schemeChoice == "custom") {
        sanitizeOfferScheme(customScheme)
    } else {
        schemeChoice to true
    }

    if (loading) {
        div {
            css { padding = 40.px; textAlign = TextAlign.center; color = Color("#94a3b8") }
            +"Loading Test Issuer / Mint…"
        }
        return@FC
    }

    if (loadError != null || issuerInfo == null) {
        div {
            css {
                background = Color("rgba(220, 38, 38, 0.14)")
                border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                borderRadius = 12.px
                padding = 20.px
                color = Color("#fca5a5")
            }
            +(loadError ?: "Issuer metadata unavailable.")
        }
        return@FC
    }

    val info = issuerInfo!!

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 20.px
        }

        if (copyBanner != null) {
            div {
                css {
                    position = web.cssom.Position.fixed
                    bottom = 20.px
                    right = 20.px
                    zIndex = web.cssom.integer(1100)
                    background = Color("#065f46")
                    color = Color("#d1fae5")
                    border = Border(1.px, LineStyle.solid, Color("#10b981"))
                    borderRadius = 8.px
                    padding = Padding(10.px, 16.px)
                    fontSize = 13.px
                    fontWeight = FontWeight.bold
                }
                +"✓ $copyBanner"
            }
        }

        if (activeConfig == null) {
            // ==================== CATALOG VIEW ====================
            // 1. Issuer Quick-Reference Card
            div {
                css {
                    background = Color("#1e293b")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 12.px
                }
                h2 {
                    css { margin = 0.px; fontSize = 22.px; color = Color("#f1f5f9") }
                    +"Test Issuer / Mint"
                }
                div {
                    css {
                        display = Display.flex
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                        gap = 8.px
                    }
                    div {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 8.px
                            overflow = Overflow.hidden
                        }
                        code {
                            css {
                                fontFamily = FontFamily.monospace
                                fontSize = 13.px
                                color = Color("#93c5fd")
                                padding = Padding(8.px, 12.px)
                                whiteSpace = WhiteSpace.nowrap
                            }
                            +info.issuerUrl
                        }
                        button {
                            css {
                                background = Color("#2563eb")
                                color = Color("#ffffff")
                                border = None.none
                                padding = Padding(8.px, 14.px)
                                fontSize = 13.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { copyToClipboard(info.issuerUrl) { flashCopied("Issuer URL copied") } }
                            +"Copy"
                        }
                    }
                    a {
                        href = toLocalIssuerPath(info.credentialIssuerMetadataUrl)
                        target = "_blank".unsafeCast<web.window.WindowTarget>()
                        css { pillLinkStyle() }
                        +"OpenID4VCI Metadata"
                    }
                    a {
                        href = toLocalIssuerPath(info.oauthAuthorizationServerMetadataUrl)
                        target = "_blank".unsafeCast<web.window.WindowTarget>()
                        css { pillLinkStyle() }
                        +"OAuth AS Metadata"
                    }
                    if (info.iacaRoots.isEmpty()) {
                        a {
                            href = toLocalIssuerPath(info.iacaPemUrl)
                            css { pillLinkStyle() }
                            +"Download IACA (PEM)"
                        }
                        a {
                            href = toLocalIssuerPath(info.iacaDerUrl)
                            css { pillLinkStyle() }
                            +"Download IACA (DER)"
                        }
                        button {
                            css { pillLinkStyle() }
                            onClick = { openExternalVerifierTool(buildX509InspectorPath(info.iaca.certPem)) }
                            +"Inspect Cert"
                        }
                    }
                }
                if (info.iacaRoots.isNotEmpty()) {
                    div {
                        css {
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 8.px
                            paddingTop = 6.px
                            borderTop = Border(1.px, LineStyle.solid, Color("#334155"))
                        }
                        span {
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                            +"IACA Root Certificates (${info.iacaRoots.size})"
                        }
                        div {
                            css {
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 6.px
                            }
                            info.iacaRoots.forEach { root ->
                                div {
                                    key = root.id
                                    css {
                                        display = Display.flex
                                        flexWrap = FlexWrap.wrap
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        gap = 8.px
                                        background = Color("#0f172a")
                                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        borderRadius = 8.px
                                        padding = Padding(8.px, 12.px)
                                    }
                                    div {
                                        css {
                                            display = Display.flex
                                            alignItems = AlignItems.center
                                            gap = 8.px
                                            flexWrap = FlexWrap.wrap
                                        }
                                        span {
                                            css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                                            +root.displayName
                                        }
                                        badgePill(root.algorithm, "#1e3a8a", "#93c5fd")
                                        code {
                                            css {
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                color = Color("#94a3b8")
                                            }
                                            +root.sha256Fingerprint.take(23).let { if (root.sha256Fingerprint.length > 23) "$it\u2026" else it }
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                        a {
                                            href = toLocalIssuerPath(root.pemUrl)
                                            css { pillLinkStyle(); padding = Padding(5.px, 10.px); fontSize = 12.px }
                                            +"PEM"
                                        }
                                        a {
                                            href = toLocalIssuerPath(root.derUrl)
                                            css { pillLinkStyle(); padding = Padding(5.px, 10.px); fontSize = 12.px }
                                            +"DER"
                                        }
                                        button {
                                            css { pillLinkStyle(); padding = Padding(5.px, 10.px); fontSize = 12.px }
                                            onClick = { openExternalVerifierTool(buildX509InspectorPath(root.certPem)) }
                                            +"Inspect"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2. Registered Wallets Panel (read-only public view + GitHub Issue onboarding)
            div {
                css {
                    background = Color("#1e293b")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 12.px
                }
                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 10.px
                    }
                    button {
                        css {
                            background = Color("transparent")
                            border = None.none
                            color = Color("#f1f5f9")
                            fontSize = 16.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            padding = 0.px
                        }
                        onClick = { walletsExpanded = !walletsExpanded }
                        +(if (walletsExpanded) "▾ Registered Wallets (${info.wallets.size})" else "▸ Registered Wallets (${info.wallets.size})")
                    }
                    div {
                        css {
                            background = Color("rgba(37, 99, 235, 0.14)")
                            border = Border(1.px, LineStyle.solid, Color("#2563eb"))
                            borderRadius = 8.px
                            padding = Padding(6.px, 12.px)
                            fontSize = 12.px
                            color = Color("#bfdbfe")
                        }
                        +"Want to test your wallet? "
                        a {
                            href = info.walletOnboardingIssueUrl
                            target = "_blank".unsafeCast<web.window.WindowTarget>()
                            rel = "noopener noreferrer"
                            css {
                                color = Color("#93c5fd")
                                fontWeight = FontWeight.bold
                                textDecoration = TextDecoration.underline
                            }
                            +"File an issue on GitHub"
                        }
                        +" with your wallet name and wallet/key attestation certificates."
                    }
                }
                if (walletsExpanded) {
                    if (info.wallets.isEmpty()) {
                        p {
                            css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8") }
                            +"No wallets are currently registered. An administrator can add trusted wallets at "
                            a {
                                href = "/admin"
                                css { color = Color("#60a5fa"); textDecoration = TextDecoration.underline }
                                +"/admin"
                            }
                            +"."
                        }
                    } else {
                        div {
                            css { overflowX = "auto".unsafeCast<Overflow>() }
                            table {
                                css {
                                    width = 100.pct
                                    borderCollapse = web.cssom.BorderCollapse.collapse
                                    fontSize = 13.px
                                }
                                thead {
                                    tr {
                                        th { css { tableHeaderStyle() }; +"Wallet Name" }
                                        th { css { tableHeaderStyle() }; +"Wallet Attestation Cert" }
                                        th { css { tableHeaderStyle() }; +"Key Attestation Cert" }
                                    }
                                }
                                tbody {
                                    info.wallets.forEach { wallet ->
                                        tr {
                                            key = wallet.name
                                            td {
                                                css { tableCellStyle(); fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                                                +wallet.name
                                            }
                                            td {
                                                css { tableCellStyle() }
                                                renderCertCell(wallet.walletAttestationCert)
                                            }
                                            td {
                                                css { tableCellStyle() }
                                                renderCertCell(wallet.keyAttestationCert)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. Credential Catalog Grid (all 11 configs)
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 12.px }
                h3 {
                    css { margin = 0.px; fontSize = 18.px; color = Color("#f1f5f9") }
                    +"Available Credentials — ${info.credentials.size} Configurations"
                }
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "repeat(auto-fill, minmax(300px, 1fr))".unsafeCast<GridTemplateColumns>()
                        gap = 14.px
                    }
                    info.credentials.forEach { cfg ->
                        val isMdoc = cfg.format == "mso_mdoc"
                        div {
                            key = cfg.configurationId
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 16.px
                                display = Display.flex
                                gap = 12.px
                                cursor = Cursor.pointer
                                transition = "border-color 0.15s".unsafeCast<web.cssom.Transition>()
                                hover { borderColor = Color("#3b82f6") }
                            }
                            onClick = { selectCredential(cfg.configurationId) }
                            img {
                                src = toLocalIssuerPath(cfg.logoUrl)
                                alt = cfg.name
                                css {
                                    width = 76.px
                                    height = 50.px
                                    objectFit = ObjectFit.cover
                                    borderRadius = 6.px
                                    flexShrink = number(0.0)
                                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                                }
                            }
                            div {
                                css {
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 6.px
                                    minWidth = 0.px
                                }
                                span {
                                    css { fontSize = 16.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                                    +cfg.name
                                }
                                div {
                                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 5.px }
                                    badgePill(
                                        if (isMdoc) "ISO mdoc" else "SD-JWT VC",
                                        if (isMdoc) "#1e3a8a" else "#4c1d95",
                                        if (isMdoc) "#93c5fd" else "#ddd6fe",
                                    )
                                }
                                code {
                                    css {
                                        fontFamily = FontFamily.monospace
                                        fontSize = 11.px
                                        color = Color("#93c5fd")
                                        wordBreak = WordBreak.breakAll
                                    }
                                    +"${cfg.configurationId} · ${cfg.docTypeOrVct}"
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // ==================== CREDENTIAL ISSUANCE VIEW ====================
            div {
                button {
                    css {
                        alignSelf = web.cssom.AlignSelf.flexStart
                        background = Color("#1e293b")
                        color = Color("#e2e8f0")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 14.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { selectCredential(null) }
                    +"← All Credentials"
                }
            }

            // Credential Header Card
            div {
                css {
                    background = Color("#1e293b")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexWrap = FlexWrap.wrap
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 16.px
                }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 14.px; minWidth = 0.px }
                    img {
                        src = toLocalIssuerPath(activeConfig.logoUrl)
                        alt = activeConfig.name
                        css {
                            width = 90.px
                            height = 58.px
                            objectFit = ObjectFit.cover
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                        }
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                            h2 { css { margin = 0.px; fontSize = 20.px; color = Color("#f1f5f9") }; +activeConfig.name }
                            val isMdoc = activeConfig.format == "mso_mdoc"
                            badgePill(
                                if (isMdoc) "ISO mdoc" else "SD-JWT VC",
                                if (isMdoc) "#1e3a8a" else "#4c1d95",
                                if (isMdoc) "#93c5fd" else "#ddd6fe",
                            )
                        }
                        code {
                            css { fontFamily = FontFamily.monospace; fontSize = 12.px; color = Color("#93c5fd"); wordBreak = WordBreak.breakAll }
                            +"${activeConfig.configurationId} · ${activeConfig.docTypeOrVct}"
                        }
                        span {
                            css { fontSize = 12.px; color = Color("#94a3b8") }
                            +formatProofPolicySummary(effectiveProofPolicy)
                            if (effectiveProofSlug != null) {
                                +" · /p/$effectiveProofSlug"
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                    a {
                        href = "/issuer/signing_certificate?credential_id=${encodeUriComponent(activeConfig.configurationId)}"
                        css { pillLinkStyle() }
                        +"Download Signing Cert (PEM)"
                    }
                    button {
                        css { pillLinkStyle() }
                        onClick = { openExternalVerifierTool(buildX509InspectorPath(info.ds.certPem)) }
                        +"Inspect DS Cert"
                    }
                }
            }

            // Flow Tabs
            div {
                css {
                    display = Display.flex
                    borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
                    gap = 4.px
                }
                listOf(
                    "auth_code" to "OpenID4VCI Authorization Code Flow",
                    "preauth" to "OpenID4VCI Pre-authorized Offer Flow",
                    "mpzpass" to "Generate MpzPass",
                ).forEach { (tabId, label) ->
                    val isSelected = activeFlowTab == tabId
                    button {
                        key = tabId
                        css {
                            flexGrow = number(1.0)
                            background = Color("transparent")
                            border = None.none
                            borderBottom = Border(2.px, LineStyle.solid, Color(if (isSelected) "#3b82f6" else "transparent"))
                            color = Color(if (isSelected) "#f1f5f9" else "#94a3b8")
                            padding = Padding(12.px, 16.px)
                            fontSize = 14.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { selectFlowTab(tabId) }
                        +label
                    }
                }
            }

            if (activeFlowTab == "auth_code") {
                val offerJson = buildAuthCodeOfferJson(effectiveIssuerUrl, activeConfig.configurationId)
                val offerUri = "$effectiveScheme://?credential_offer=${encodeUriComponent(offerJson)}"
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "minmax(0, 1.3fr) minmax(0, 1fr)".unsafeCast<GridTemplateColumns>()
                        gap = 20.px
                        alignItems = AlignItems.start
                        onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                            gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                        }
                    }

                    ProofPolicyComponent {
                        policy = effectiveProofPolicy
                        supportsKeyless = activeConfig.supportsKeyless
                        defaultKeyless = activeConfig.keyless
                        issuerUrl = info.issuerUrl
                        onPolicyChanged = ::applyProofPolicyChange
                    }

                    div {
                        css {
                            background = Color("#1e293b")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 12.px
                            padding = 24.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            alignItems = AlignItems.center
                            gap = 16.px
                        }
                        p {
                            css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8"); textAlign = TextAlign.center; maxWidth = 600.px }
                            +(if (needsIdentity) {
                                "Scan the QR code with a wallet or launch on this device. You can select an identity and customize the provisioned data elements in the authorization sheet (/issuer/authorize)."
                            } else {
                                "Scan the QR code with a wallet or launch on this device. You can customize the provisioned data elements in the authorization sheet (/issuer/authorize)."
                            })
                        }
                        renderSchemeSelector(schemeChoice, customScheme, customSchemeValid, { schemeChoice = it }, { customScheme = it })
                        div {
                            css {
                                background = Color("#ffffff")
                                padding = 14.px
                                borderRadius = 12.px
                            }
                            QrCodeSvg {
                                content = offerUri
                                sizePx = 220
                            }
                        }
                        div {
                            css { display = Display.flex; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.center; gap = 10.px }
                            button {
                                css { primaryButtonStyle() }
                                onClick = { invokeDcApiOffer(offerJson) { dcApiNotice = it } }
                                +"Invoke W3C Digital Credentials API"
                            }
                            a {
                                href = offerUri
                                css { secondaryLinkButtonStyle() }
                                +"Open via $effectiveScheme://"
                            }
                            button {
                                css { secondaryButtonStyle() }
                                onClick = { copyToClipboard(offerUri) { flashCopied("Offer URI copied") } }
                                +"Copy Offer URI"
                            }
                        }
                        if (dcApiNotice != null) {
                            p { css { margin = 0.px; fontSize = 12.px; color = Color("#fcd34d") }; +dcApiNotice!! }
                        }
                        renderRawOfferToggle(showRawOfferJson, offerJson) { showRawOfferJson = !showRawOfferJson }
                    }
                }
            } else {
                // Pre-authorized Offer Flow (2-column desktop, stacked mobile)
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "minmax(0, 1.6fr) minmax(0, 1fr)".unsafeCast<GridTemplateColumns>()
                        gap = 20.px
                        alignItems = web.cssom.AlignItems.start
                        onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                            gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                        }
                    }

                    // LEFT COLUMN: Identity, Customizer, TxCode & Generate button
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
                        if (needsIdentity) {
                            div {
                                css {
                                    background = Color("#1e293b")
                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                    borderRadius = 12.px
                                    padding = 16.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }
                                label {
                                    css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                                    +"Identity"
                                }
                                div {
                                    css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px }
                                    if (activeIdentity?.portraitUrl != null) {
                                        img {
                                            src = activeIdentity.portraitUrl
                                            alt = activeIdentity.displayName
                                            css {
                                                width = 38.px
                                                height = 38.px
                                                borderRadius = 999.px
                                                objectFit = ObjectFit.cover
                                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                            }
                                        }
                                    }
                                    select {
                                        value = activeIdentity?.id.orEmpty()
                                        css {
                                            flexGrow = number(1.0)
                                            background = Color("#0f172a")
                                            color = Color("#f1f5f9")
                                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                                            borderRadius = 8.px
                                            padding = Padding(9.px, 12.px)
                                            fontSize = 13.px
                                        }
                                        onChange = { e ->
                                            selectedIdentityId = e.target.unsafeCast<HTMLSelectElement>().value
                                            generatedOffer = null
                                            generatedMpzPass = null
                                        }
                                        identities.forEach { person ->
                                            val ageTag = computeAgeLabel(person.birthDate)
                                            val jp2Tag = if (person.portraitMediaType.contains("jp2")) " · JPEG2000" else ""
                                            option {
                                                key = person.id
                                                value = person.id
                                                +"${person.displayName} (${ageTag ?: person.birthDate}$jp2Tag)"
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if (draftLoading) {
                            div {
                                css { color = Color("#94a3b8"); fontSize = 13.px; padding = 8.px }
                                +"Loading credential data elements…"
                            }
                        } else {
                            DataElementCustomizerComponent {
                                draft = matchedDraft
                                baselineDraft = initialDraft?.takeIf {
                                    it.configurationId == activeConfig.configurationId && (!needsIdentity || it.identityId == activeIdentity?.id)
                                }
                                onDraftChanged = {
                                    currentDraft = it
                                    generatedMpzPass = null
                                }
                            }
                            if (activeFlowTab == "mpzpass") {
                                MpzPassOptionsComponent {
                                    options = effectiveMpzPassOptions
                                    defaultOptions = defaultMpzPassOptions
                                    format = activeConfig.format
                                    supportsKeyless = activeConfig.supportsKeyless
                                    onOptionsChanged = {
                                        mpzPassOptions = it
                                        generatedMpzPass = null
                                        mpzPassError = null
                                    }
                                }
                            } else {
                                ProofPolicyComponent {
                                    policy = effectiveProofPolicy
                                    supportsKeyless = activeConfig.supportsKeyless
                                    defaultKeyless = activeConfig.keyless
                                    issuerUrl = info.issuerUrl
                                    onPolicyChanged = ::applyProofPolicyChange
                                }
                            }
                            KeyAuthorizationsComponent {
                                draft = tabDraft
                                baselineDraft = initialDraft?.takeIf {
                                    it.configurationId == activeConfig.configurationId && (!needsIdentity || it.identityId == activeIdentity?.id)
                                }
                                knownTransactions = info.knownMdocTransactions
                                onDraftChanged = {
                                    currentDraft = it
                                    generatedMpzPass = null
                                }
                            }
                            CryptoOptionsComponent {
                                draft = matchedDraft
                                iacaRoots = info.iacaRoots
                                signingAlgorithms = info.supportedIssuerSigningAlgorithms
                                digestAlgorithms = info.supportedDigestAlgorithms
                                onDraftChanged = {
                                    currentDraft = it
                                    generatedMpzPass = null
                                }
                            }
                            RevocationOptionsComponent {
                                draft = matchedDraft
                                onDraftChanged = {
                                    currentDraft = it
                                    generatedMpzPass = null
                                }
                            }
                        }

                        if (activeFlowTab == "mpzpass") {
                            div {
                                css {
                                    background = Color("#1e293b")
                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                    borderRadius = 12.px
                                    padding = 16.px
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    flexWrap = FlexWrap.wrap
                                    gap = 12.px
                                }
                                span {
                                    css { fontSize = 12.px; color = Color("#94a3b8") }
                                    +"Generates a portable .mpzpass file (kept in RAM for 15 minutes for QR/phone download)."
                                }
                                button {
                                    disabled = generatingMpzPass || draftLoading || (needsIdentity && activeIdentity == null)
                                    css { primaryButtonStyle(); marginLeft = web.cssom.Auto.auto }
                                    onClick = {
                                        val id = activeIdentity
                                        if (!needsIdentity || id != null) {
                                            generatingMpzPass = true
                                            mpzPassError = null
                                            mainScope.launch {
                                                try {
                                                    val resp = IssuerApiClient.generateMpzPass(
                                                        MpzPassGenerateRequestDto(
                                                            configurationId = activeConfig.configurationId,
                                                            identityId = if (needsIdentity) id?.id else null,
                                                            draft = tabDraft?.copy(
                                                                proofPolicy = if (effectiveMpzPassOptions.keyless) {
                                                                    ProofPolicyDto.defaultFor(keyless = true)
                                                                } else {
                                                                    ProofPolicyDto.defaultFor(keyless = false)
                                                                }
                                                            ),
                                                            keyless = effectiveMpzPassOptions.keyless,
                                                            deviceKeyAlgorithm = effectiveMpzPassOptions.deviceKeyAlgorithm,
                                                            credentialCount = effectiveMpzPassOptions.credentialCount,
                                                            userAuthenticationRequired = effectiveMpzPassOptions.userAuthenticationRequired,
                                                            shareable = effectiveMpzPassOptions.shareable,
                                                            signPassEnvelope = effectiveMpzPassOptions.signPassEnvelope,
                                                            includeClaimGroupsMetadata = effectiveMpzPassOptions.includeClaimGroupsMetadata,
                                                            includeIsoMdocClaimsMetadata = effectiveMpzPassOptions.includeIsoMdocClaimsMetadata,
                                                            includeSdJwtVcClaimsMetadata = effectiveMpzPassOptions.includeSdJwtVcClaimsMetadata,
                                                        )
                                                    )
                                                    generatedMpzPass = resp
                                                } catch (e: Throwable) {
                                                    mpzPassError = e.message ?: "Failed to generate .mpzpass."
                                                } finally {
                                                    generatingMpzPass = false
                                                }
                                            }
                                        }
                                    }
                                    +(if (generatingMpzPass) "Generating .mpzpass…" else "Generate .mpzpass")
                                }
                            }
                            if (mpzPassError != null) {
                                div {
                                    css {
                                        background = Color("rgba(220, 38, 38, 0.15)")
                                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                                        borderRadius = 8.px
                                        padding = Padding(10.px, 14.px)
                                        fontSize = 13.px
                                        color = Color("#fca5a5")
                                    }
                                    +mpzPassError!!
                                }
                            }
                        } else {
                            // Tx code & scheme controls
                            div {
                                css {
                                    background = Color("#1e293b")
                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                    borderRadius = 12.px
                                    padding = 16.px
                                    display = Display.flex
                                    flexWrap = FlexWrap.wrap
                                    alignItems = AlignItems.flexEnd
                                    gap = 12.px
                                }
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                    label { css { fontSize = 12.px; color = Color("#94a3b8") }; +"Transaction Code" }
                                    select {
                                        value = txKind
                                        css { controlSelectStyle() }
                                        onChange = { txKind = it.target.unsafeCast<HTMLSelectElement>().value }
                                        option { value = "none"; +"None" }
                                        option { value = "n4"; +"4 digits" }
                                        option { value = "a4"; +"4 letters/digits" }
                                        option { value = "n6"; +"6 digits" }
                                        option { value = "a6"; +"6 letters/digits" }
                                    }
                                }
                                if (txKind != "none") {
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; flexGrow = number(1.0); minWidth = 140.px }
                                        label { css { fontSize = 12.px; color = Color("#94a3b8") }; +"Prompt" }
                                        input {
                                            type = "text".unsafeCast<InputType>()
                                            value = txPrompt
                                            css { controlInputStyle() }
                                            onChange = { txPrompt = it.target.unsafeCast<HTMLInputElement>().value }
                                        }
                                    }
                                }
                                renderSchemeSelector(schemeChoice, customScheme, customSchemeValid, { schemeChoice = it }, { customScheme = it })
                                button {
                                    disabled = generatingOffer || draftLoading || (needsIdentity && activeIdentity == null)
                                    css { primaryButtonStyle(); marginLeft = web.cssom.Auto.auto }
                                    onClick = {
                                        val id = activeIdentity
                                        if (!needsIdentity || id != null) {
                                            generatingOffer = true
                                            offerError = null
                                            dcApiNotice = null
                                            mainScope.launch {
                                                try {
                                                    val resp = IssuerApiClient.createPreauthorizedOffer(
                                                        PreauthorizedOfferRequestDto(
                                                            configurationId = activeConfig.configurationId,
                                                            identityId = if (needsIdentity) id?.id else null,
                                                            txKind = txKind,
                                                            txPrompt = if (txKind != "none") txPrompt else null,
                                                            urlScheme = effectiveScheme,
                                                            draft = matchedDraft?.copy(proofPolicy = effectiveProofPolicy),
                                                            proofPolicy = effectiveProofPolicy,
                                                        )
                                                    )
                                                    generatedOffer = resp
                                                } catch (e: Throwable) {
                                                    offerError = e.message ?: "Failed to generate offer."
                                                } finally {
                                                    generatingOffer = false
                                                }
                                            }
                                        }
                                    }
                                    +(if (generatingOffer) "Generating…" else "Generate Pre-Authorized Offer")
                                }
                            }

                            if (offerError != null) {
                                div {
                                    css {
                                        background = Color("rgba(220, 38, 38, 0.15)")
                                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                                        borderRadius = 8.px
                                        padding = Padding(10.px, 14.px)
                                        fontSize = 13.px
                                        color = Color("#fca5a5")
                                    }
                                    +offerError!!
                                }
                            }
                        }
                    }

                    // RIGHT COLUMN: Live Card Art Preview + Generated Offer Card (sticky on desktop)
                    div {
                        css {
                            position = Position.sticky
                            top = 16.px
                            background = Color("#1e293b")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 12.px
                            padding = 20.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            alignItems = AlignItems.center
                            gap = 14.px
                            onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                                position = Position.static
                            }
                        }
                        CardArtPreviewComponent {
                            configurationId = activeConfig.configurationId
                            identityId = if (needsIdentity) activeIdentity?.id else null
                            requiresIdentity = needsIdentity
                            draft = matchedDraft
                            isDraftLoading = draftLoading
                            fallbackImageUrl = toLocalIssuerPath(activeConfig.logoUrl)
                            fallbackTitle = activeConfig.name
                        }
                        if (activeFlowTab == "mpzpass") {
                            val pass = generatedMpzPass
                            if (pass == null) {
                                p {
                                    css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8"); textAlign = TextAlign.center; padding = Padding(8.px, 12.px) }
                                    +(if (needsIdentity) {
                                        "Pick an identity, configure MpzPass options and data elements, and click \"Generate .mpzpass\" to create a downloadable file and phone QR code."
                                    } else {
                                        "Configure MpzPass options and data elements, and click \"Generate .mpzpass\" to create a downloadable file and phone QR code."
                                    })
                                }
                            } else {
                                div {
                                    css {
                                        width = 100.pct
                                        display = Display.flex
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        gap = 8.px
                                        flexWrap = FlexWrap.wrap
                                    }
                                    h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +"MpzPass Ready" }
                                    badgePill("Expires ${formatEpochDateTime(pass.expiresAtEpochSeconds)}", "#064e3b", "#34d399")
                                }
                                div {
                                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px; justifyContent = JustifyContent.center }
                                    badgePill(formatMpzPassByteSize(pass.byteSize), "#1e3a8a", "#93c5fd")
                                    badgePill("${pass.credentialCount} cred${if (pass.credentialCount == 1) "" else "s"}", "#334155", "#e2e8f0")
                                    badgePill(
                                        if (pass.signedEnvelope) "Signed" else "Unsigned",
                                        if (pass.signedEnvelope) "#064e3b" else "#78350f",
                                        if (pass.signedEnvelope) "#6ee7b7" else "#fcd34d",
                                    )
                                    badgePill(
                                        if (pass.keyless) "Keyless" else "Key-bound",
                                        "#334155",
                                        "#cbd5e1",
                                    )
                                }
                                div {
                                    css { background = Color("#ffffff"); padding = 12.px; borderRadius = 12.px }
                                    QrCodeSvg {
                                        content = pass.downloadUrl
                                        sizePx = 220
                                    }
                                }
                                span {
                                    css { fontSize = 12.px; color = Color("#94a3b8"); textAlign = TextAlign.center }
                                    +"Scan on phone to download & import .mpzpass"
                                }
                                code {
                                    css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd"); wordBreak = WordBreak.breakAll }
                                    +pass.filename
                                }
                                div {
                                    css { width = 100.pct; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                                    a {
                                        href = toLocalIssuerPath(pass.downloadUrl)
                                        download = pass.filename
                                        css { primaryButtonStyle(); width = 100.pct; textAlign = TextAlign.center; textDecoration = None.none; boxSizing = web.cssom.BoxSizing.borderBox }
                                        +"Download .mpzpass"
                                    }
                                    button {
                                        css { secondaryButtonStyle(); width = 100.pct }
                                        onClick = { copyToClipboard(pass.downloadUrl) { flashCopied("Download URL copied") } }
                                        +"Copy Download URL"
                                    }
                                }
                            }
                        } else {
                            val offer = generatedOffer
                            if (offer == null) {
                                p {
                                    css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8"); textAlign = TextAlign.center; padding = Padding(8.px, 12.px) }
                                    +(if (needsIdentity) {
                                        "Pick an identity, optionally customize the data elements, and click \"Generate Pre-Authorized Offer\" to create a single-use QR code and PIN."
                                    } else {
                                        "Optionally customize the data elements, and click \"Generate Pre-Authorized Offer\" to create a single-use QR code and PIN."
                                    })
                                }
                            } else {
                                div {
                                    css {
                                        width = 100.pct
                                        display = Display.flex
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        gap = 8.px
                                        flexWrap = FlexWrap.wrap
                                    }
                                    h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +"Pre-Authorized Offer Ready" }
                                    badgePill("Expires ${formatEpochDateTime(offer.expiresAtEpochSeconds)}", "#064e3b", "#34d399")
                                }
                                if (offer.txCode != null) {
                                    div {
                                        css {
                                            width = 100.pct
                                            background = Color("#0f172a")
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            borderRadius = 10.px
                                            padding = Padding(12.px, 16.px)
                                            display = Display.flex
                                            justifyContent = JustifyContent.spaceBetween
                                            alignItems = AlignItems.center
                                            boxSizing = web.cssom.BoxSizing.borderBox
                                        }
                                        div {
                                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                            span {
                                                css { fontSize = 10.px; fontWeight = FontWeight.bold; color = Color("#94a3b8"); letterSpacing = 0.08.em }
                                                +(offer.txPrompt ?: "TRANSACTION CODE (PIN)").uppercase()
                                            }
                                            code {
                                                css {
                                                    fontFamily = FontFamily.monospace
                                                    fontSize = 26.px
                                                    fontWeight = FontWeight.bold
                                                    color = Color("#f8fafc")
                                                    letterSpacing = 0.25.em
                                                }
                                                +offer.txCode
                                            }
                                        }
                                        button {
                                            css { secondaryButtonStyle() }
                                            onClick = { copyToClipboard(offer.txCode) { flashCopied("PIN copied") } }
                                            +"Copy"
                                        }
                                    }
                                }
                                div {
                                    css { background = Color("#ffffff"); padding = 12.px; borderRadius = 12.px }
                                    QrCodeSvg {
                                        content = offer.offerUri
                                        sizePx = 220
                                    }
                                }
                                div {
                                    css { width = 100.pct; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                                    button {
                                        css { primaryButtonStyle(); width = 100.pct }
                                        onClick = { invokeDcApiOffer(offer.offerJson) { dcApiNotice = it } }
                                        +"Invoke W3C Digital Credentials API"
                                    }
                                    a {
                                        href = offer.offerUri
                                        css { secondaryLinkButtonStyle(); width = 100.pct; textAlign = TextAlign.center; boxSizing = web.cssom.BoxSizing.borderBox }
                                        +"Open via $effectiveScheme://"
                                    }
                                    button {
                                        css { secondaryButtonStyle(); width = 100.pct }
                                        onClick = { copyToClipboard(offer.offerUri) { flashCopied("Offer URI copied") } }
                                        +"Copy Offer URI"
                                    }
                                }
                                if (dcApiNotice != null) {
                                    p { css { margin = 0.px; fontSize = 12.px; color = Color("#fcd34d"); textAlign = TextAlign.center }; +dcApiNotice!! }
                                }
                                renderRawOfferToggle(showRawOfferJson, offer.offerJson) { showRawOfferJson = !showRawOfferJson }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderCertCell(cert: WalletCertSummaryDto) {
    div {
        css { display = Display.flex; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center; gap = 6.px }
        span { css { color = Color("#cbd5e1") }; +"CN=${cert.subjectCommonName} · Exp ${formatEpochDate(cert.notAfterEpochSeconds)}" }
        button {
            css {
                background = Color("transparent")
                border = None.none
                color = Color("#60a5fa")
                fontSize = 12.px
                fontWeight = FontWeight.bold
                cursor = Cursor.pointer
                padding = 0.px
                hover { textDecoration = TextDecoration.underline }
            }
            onClick = { openExternalVerifierTool(buildX509InspectorPath(cert.certPem)) }
            +"Inspect"
        }
    }
}

private fun react.ChildrenBuilder.renderSchemeSelector(
    schemeChoice: String,
    customScheme: String,
    customSchemeValid: Boolean,
    onSchemeChange: (String) -> Unit,
    onCustomChange: (String) -> Unit,
) {
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
        label { css { fontSize = 12.px; color = Color("#94a3b8") }; +"URI Scheme" }
        div {
            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
            select {
                value = schemeChoice
                css { controlSelectStyle() }
                onChange = { onSchemeChange(it.target.unsafeCast<HTMLSelectElement>().value) }
                option { value = "openid-credential-offer"; +"openid-credential-offer://" }
                option { value = "haip-vci"; +"haip-vci://" }
                option { value = "custom"; +"Custom…" }
            }
            if (schemeChoice == "custom") {
                input {
                    type = "text".unsafeCast<InputType>()
                    value = customScheme
                    placeholder = "mywallet"
                    css {
                        controlInputStyle()
                        width = 120.px
                        if (!customSchemeValid) {
                            borderColor = Color("#ef4444")
                        }
                    }
                    onChange = { onCustomChange(it.target.unsafeCast<HTMLInputElement>().value) }
                }
            }
        }
        if (schemeChoice == "custom" && !customSchemeValid) {
            span {
                css { fontSize = 11.px; color = Color("#fca5a5") }
                +"Invalid scheme — using openid-credential-offer://"
            }
        }
    }
}

private fun react.ChildrenBuilder.renderRawOfferToggle(
    expanded: Boolean,
    offerJson: String,
    onToggle: () -> Unit,
) {
    div {
        css {
            width = 100.pct
            background = Color("#0f172a")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 8.px
            padding = Padding(8.px, 12.px)
            boxSizing = web.cssom.BoxSizing.borderBox
        }
        button {
            css {
                width = 100.pct
                background = Color("transparent")
                border = None.none
                color = Color("#cbd5e1")
                fontSize = 12.px
                fontWeight = FontWeight.bold
                textAlign = TextAlign.left
                cursor = Cursor.pointer
                padding = 0.px
            }
            onClick = { onToggle() }
            +(if (expanded) "▾ Raw credential_offer JSON" else "▸ Raw credential_offer JSON")
        }
        if (expanded) {
            pre {
                css {
                    margin = web.cssom.Margin(8.px, 0.px, 0.px, 0.px)
                    fontFamily = FontFamily.monospace
                    fontSize = 11.px
                    color = Color("#93c5fd")
                    overflowX = "auto".unsafeCast<Overflow>()
                    whiteSpace = WhiteSpace.preWrap
                    wordBreak = WordBreak.breakAll
                }
                +prettyPrintJson(offerJson)
            }
        }
    }
}

private val prettyJson = Json { prettyPrint = true }
private fun prettyPrintJson(raw: String): String = try {
    prettyJson.encodeToString(kotlinx.serialization.json.JsonElement.serializer(), Json.parseToJsonElement(raw))
} catch (_: Throwable) {
    raw
}

private fun react.ChildrenBuilder.badgePill(text: String, bg: String, fg: String) {
    span {
        css {
            fontSize = 11.px
            fontWeight = FontWeight.bold
            padding = Padding(2.px, 8.px)
            borderRadius = 999.px
            background = Color(bg)
            color = Color(fg)
        }
        +text
    }
}

private fun PropertiesBuilder.pillLinkStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(8.px, 12.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    textDecoration = None.none
    cursor = Cursor.pointer
    hover { borderColor = Color("#3b82f6") }
}

private fun PropertiesBuilder.primaryButtonStyle() {
    background = Color("#2563eb")
    color = Color("#ffffff")
    border = None.none
    borderRadius = 8.px
    padding = Padding(10.px, 16.px)
    fontSize = 13.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
    hover { background = Color("#1d4ed8") }
}

private fun PropertiesBuilder.secondaryButtonStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(9.px, 14.px)
    fontSize = 13.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
    hover { borderColor = Color("#3b82f6") }
}

private fun PropertiesBuilder.secondaryLinkButtonStyle() {
    secondaryButtonStyle()
    textDecoration = None.none
    display = Display.inlineBlock
}

private fun PropertiesBuilder.controlSelectStyle() {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(9.px, 10.px)
    fontSize = 13.px
}

private fun PropertiesBuilder.controlInputStyle() {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(9.px, 10.px)
    fontSize = 13.px
}

private fun PropertiesBuilder.tableHeaderStyle() {
    textAlign = TextAlign.left
    padding = Padding(8.px, 10.px)
    fontSize = 11.px
    fontWeight = FontWeight.bold
    color = Color("#94a3b8")
    borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
}

private fun PropertiesBuilder.tableCellStyle() {
    padding = Padding(10.px, 10.px)
    borderBottom = Border(1.px, LineStyle.solid, Color("#1e293b"))
    color = Color("#cbd5e1")
    onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
        fontSize = 12.px
    }
}
