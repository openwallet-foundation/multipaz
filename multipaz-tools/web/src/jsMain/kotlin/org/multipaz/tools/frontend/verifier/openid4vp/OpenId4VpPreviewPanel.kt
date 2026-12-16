@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.badgeChip
import org.multipaz.tools.frontend.verifier.validateOpenId4VpScheme
import org.multipaz.util.fromBase64Url
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useState
import web.cssom.AlignItems
import web.cssom.Auto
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
import web.cssom.Padding
import web.cssom.Position
import web.cssom.TextAlign
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.pct
import web.cssom.px
import web.html.InputType

external interface OpenId4VpPreviewPanelProps : Props {
    var draft: OpenId4VpRequestDraft
    var onChangeDraft: (OpenId4VpRequestDraft) -> Unit
    var previewRequest: AuthorizationRequest?
    var previewTranscriptHex: String
    var previewError: String
    var dcApiAvailable: Boolean
    var isInvoking: Boolean
    var invokeError: String
    var onInvokeDcApi: () -> Unit
    var onStartUriScheme: () -> Unit
    var onShareShortLink: () -> Unit
    var onOpenTrustedIssuers: () -> Unit
    var onVerifyManualResponse: (rawInput: String) -> Unit
}

private val prettyPreviewJson = Json { prettyPrint = true }

val OpenId4VpPreviewPanel: FC<OpenId4VpPreviewPanelProps> = FC { props ->
    val draft = props.draft
    var previewTab by useState("wire") // "wire" | "claims" | "jwt" | "transcript"
    var showClientMetadata by useState(false)
    var showMsoMdocConfig by useState(false)
    var showMsoMdocZkConfig by useState(false)
    var showSdJwtConfig by useState(false)
    var showAdvancedRequestParams by useState(false)
    var newOriginInput by useState("")
    var newOriginError by useState("")
    var newClaimKeyInput by useState("")
    var newClaimValueInput by useState("")
    var newClaimError by useState("")
    var showManualDrawer by useState(false)
    var manualInput by useState("")
    var copiedPreview by useState(false)

    val supportedCurves = supportedOpenId4VpEncryptionCurves()
    val supportedResponseAlgs = supportedOpenId4VpResponseEncryptionAlgs()
    val supportedEncAlgs = supportedOpenId4VpEncryptionAlgorithms()
    val supportedCoseAlgs = supportedOpenId4VpMdocCoseAlgorithms()
    val supportedJoseAlgs = supportedOpenId4VpSdJwtJoseAlgorithms()
    val schemeError = if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME &&
        validateOpenId4VpScheme(draft.uriScheme) == null
    ) {
        "Invalid URI scheme (allowed custom schemes like 'openid4vp', not http/https/javascript/data)."
    } else {
        null
    }

    val previewText = buildPreviewText(
        tab = previewTab,
        draft = draft,
        previewRequest = props.previewRequest,
        previewTranscriptHex = props.previewTranscriptHex,
        previewError = props.previewError,
    )

    div {
        css {
            position = Position.sticky
            top = 16.px
            minWidth = 0.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
            onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                position = Position.static
            }
        }

        // Transport & Encryption Controls Card
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 12.px
                padding = 14.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                span {
                    css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"Transport & Response Security"
                }
                val modeStr = when (draft.transportMode) {
                    OpenId4VpTransportMode.W3C_DC_API -> if (draft.encryptResponse) "dc_api.jwt" else "dc_api"
                    OpenId4VpTransportMode.URI_SCHEME -> if (draft.encryptResponse) "direct_post.jwt" else "direct_post"
                }
                badgeChip(
                    text = modeStr,
                    bgHex = if (draft.encryptResponse) "#064e3b" else "#334155",
                    fgHex = if (draft.encryptResponse) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300,
                )
            }

            // Transport selector
            div {
                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                OpenId4VpTransportMode.entries.forEach { tMode ->
                    val active = draft.transportMode == tMode
                    button {
                        key = tMode.name
                        css {
                            flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 130.px)
                            padding = Padding(7.px, 10.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                            background = Color(if (active) "#0c4a6e" else VerifierColors.SLATE_950)
                            color = Color(if (active) "#e0f2fe" else VerifierColors.SLATE_300)
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { props.onChangeDraft(draft.copy(transportMode = tMode)) }
                        +tMode.label
                    }
                }
            }

            // JWE Response Encryption Section (ON by default)
            div {
                css {
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 8.px
                    padding = 10.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 8.px
                }
                label {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.EMERALD_400); cursor = Cursor.pointer }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = draft.encryptResponse
                        onChange = { ev -> props.onChangeDraft(draft.copy(encryptResponse = ev.target.checked)) }
                    }
                    +"Encrypt Response with JWE (ECDH-ES / JOSE-HPKE)"
                }
                if (draft.encryptResponse) {
                    renderResponseEncryptionKeysEditor(
                        draft = draft,
                        supportedCurves = supportedCurves,
                        supportedResponseAlgs = supportedResponseAlgs,
                        onChangeDraft = props.onChangeDraft,
                    )
                    if (draft.responseEncryptionKeys.any { it.alg == Algorithm.ECDH_ES }) {
                        label {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = draft.requireApv
                                onChange = { ev -> props.onChangeDraft(draft.copy(requireApv = ev.target.checked)) }
                            }
                            +"Require JWE 'apv' bound to nonce (ECDH-ES)"
                        }
                    }
                    if (anyOpenId4VpKeyIsHpke(draft.responseEncryptionKeys)) {
                        span {
                            css { fontSize = 10.px; color = Color(VerifierColors.SKY_400) }
                            +"JOSE-HPKE binds OpenID4VP 1.1 session_info (origin/client_id, nonce, response_uri) into HPKE info / recipient_extra_info."
                        }
                    }
                }
            }

            // Client Metadata Disclosure Panel
            renderClientMetadataDisclosureSection(
                draft = draft,
                showClientMetadata = showClientMetadata,
                onToggleClientMetadata = { showClientMetadata = !showClientMetadata },
                showMsoMdocConfig = showMsoMdocConfig,
                onToggleMsoMdocConfig = { showMsoMdocConfig = !showMsoMdocConfig },
                showMsoMdocZkConfig = showMsoMdocZkConfig,
                onToggleMsoMdocZkConfig = { showMsoMdocZkConfig = !showMsoMdocZkConfig },
                showSdJwtConfig = showSdJwtConfig,
                onToggleSdJwtConfig = { showSdJwtConfig = !showSdJwtConfig },
                supportedEncAlgs = supportedEncAlgs,
                supportedCoseAlgs = supportedCoseAlgs,
                supportedJoseAlgs = supportedJoseAlgs,
                onChangeDraft = props.onChangeDraft,
            )

            // Advanced Request Parameters Disclosure Panel (exp, aud, expected_origins, custom claims)
            renderAdvancedRequestParamsDisclosureSection(
                draft = draft,
                expanded = showAdvancedRequestParams,
                onToggleExpanded = { showAdvancedRequestParams = !showAdvancedRequestParams },
                newOriginInput = newOriginInput,
                onChangeNewOriginInput = { v -> newOriginInput = v; newOriginError = "" },
                newOriginError = newOriginError,
                onChangeNewOriginError = { err -> newOriginError = err },
                newClaimKeyInput = newClaimKeyInput,
                onChangeNewClaimKeyInput = { v -> newClaimKeyInput = v; newClaimError = "" },
                newClaimValueInput = newClaimValueInput,
                onChangeNewClaimValueInput = { v -> newClaimValueInput = v; newClaimError = "" },
                newClaimError = newClaimError,
                onChangeNewClaimError = { err -> newClaimError = err },
                onResetTransientInputs = {
                    newOriginInput = ""
                    newOriginError = ""
                    newClaimKeyInput = ""
                    newClaimValueInput = ""
                    newClaimError = ""
                },
                onChangeDraft = props.onChangeDraft,
            )

            // URI Scheme Options
            if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 8.px
                        padding = 10.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 8.px
                    }
                    div {
                        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"Scheme:" }
                        input {
                            type = "text".unsafeCast<InputType>()
                            value = draft.uriScheme
                            onChange = { ev -> props.onChangeDraft(draft.copy(uriScheme = ev.target.value)) }
                            css {
                                width = 120.px
                                minWidth = 0.px
                                maxWidth = 100.pct
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(if (schemeError != null) "#ef4444" else VerifierColors.SLATE_700))
                                borderRadius = 6.px
                                padding = Padding(4.px, 8.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                            }
                        }
                        label {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 5.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = draft.includeState
                                onChange = { ev -> props.onChangeDraft(draft.copy(includeState = ev.target.checked)) }
                            }
                            +"Send & verify 'state'"
                        }
                    }
                    if (schemeError != null) {
                        div { css { fontSize = 11.px; color = Color("#fca5a5") }; +schemeError }
                    }
                    div {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                        +"Request Passing Mode (Interop Testing)"
                    }
                    select {
                        value = draft.uriRequestPassingMode.name
                        onChange = { ev ->
                            val mode = OpenId4VpUriRequestPassingMode.valueOf(ev.target.value)
                            props.onChangeDraft(draft.copy(uriRequestPassingMode = mode))
                        }
                        css {
                            width = 100.pct
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px
                            padding = Padding(5.px, 8.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 11.px
                        }
                        OpenId4VpUriRequestPassingMode.entries.forEach { m ->
                            option { value = m.name; +m.label }
                        }
                    }
                    if (draft.uriRequestPassingMode == OpenId4VpUriRequestPassingMode.BY_VALUE) {
                        div {
                            css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                            +"Note: Multipaz Wallet uses request_uri today; request= by value is provided for third-party wallet interop testing."
                        }
                    }
                    if (!window.location.origin.startsWith("https://", ignoreCase = true)) {
                        val fallbackHost = window.location.host.ifBlank { "verifier.example.org" }
                        div {
                            css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                            +"Note: OpenID4VP URI Scheme requires HTTPS for request_uri and response_uri. Preview uses https://$fallbackHost; serve this page over HTTPS to run live URI Scheme sessions."
                        }
                    }
                }
            }

            if (props.previewError.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                        borderRadius = 8.px
                        padding = 8.px
                        fontSize = 11.px
                        color = Color("#fecaca")
                    }
                    +props.previewError
                }
            }
            if (props.invokeError.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                        borderRadius = 8.px
                        padding = 8.px
                        fontSize = 11.px
                        color = Color("#fecaca")
                    }
                    +props.invokeError
                }
            }

            // Primary Invoke Button
            val hasBlockingError = props.previewError.isNotEmpty() || props.previewRequest == null || schemeError != null
            when (draft.transportMode) {
                OpenId4VpTransportMode.W3C_DC_API -> {
                    button {
                        css {
                            width = 100.pct
                            padding = Padding(11.px, 14.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color(if (hasBlockingError || !props.dcApiAvailable || props.isInvoking) VerifierColors.SLATE_700 else VerifierColors.BLUE_600)
                            color = Color("#ffffff")
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            cursor = if (hasBlockingError || !props.dcApiAvailable || props.isInvoking) Cursor.notAllowed else Cursor.pointer
                        }
                        disabled = hasBlockingError || !props.dcApiAvailable || props.isInvoking
                        onClick = { props.onInvokeDcApi() }
                        +when {
                            props.isInvoking -> "Waiting for Wallet..."
                            !props.dcApiAvailable -> "W3C Digital Credentials API Unavailable in Browser"
                            else -> "Invoke Digital Credentials API"
                        }
                    }
                }
                OpenId4VpTransportMode.URI_SCHEME -> {
                    button {
                        css {
                            width = 100.pct
                            padding = Padding(11.px, 14.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color(if (hasBlockingError || props.isInvoking) VerifierColors.SLATE_700 else VerifierColors.EMERALD_600)
                            color = Color("#ffffff")
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            cursor = if (hasBlockingError || props.isInvoking) Cursor.notAllowed else Cursor.pointer
                        }
                        disabled = hasBlockingError || props.isInvoking
                        onClick = { props.onStartUriScheme() }
                        +"Start URI Scheme Session (QR / Deep Link)"
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                button {
                    css {
                        flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 120.px)
                        padding = Padding(6.px, 10.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_300)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onShareShortLink() }
                    +"Share Template Link"
                }
                button {
                    css {
                        flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 120.px)
                        padding = Padding(6.px, 10.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onOpenTrustedIssuers() }
                    +"Trusted Issuers"
                }
            }
        }

        // Live Wire Preview Card
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 12.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 8.px
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                div {
                    css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap }
                    val tabs = buildList {
                        add("wire" to if (draft.transportMode == OpenId4VpTransportMode.W3C_DC_API) "DC API Request" else "Launch URI")
                        add("claims" to "Claims JSON")
                        if (props.previewRequest?.requestJwt != null) add("jwt" to "Request JWT")
                        add("transcript" to "SessionTranscript")
                    }
                    tabs.forEach { (tid, labelText) ->
                        val active = previewTab == tid
                        button {
                            key = tid
                            css {
                                padding = Padding(4.px, 8.px)
                                borderRadius = 6.px
                                border = None.none
                                background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                                color = Color(if (active) "#ffffff" else VerifierColors.SLATE_300)
                                fontSize = 11.px
                                cursor = Cursor.pointer
                            }
                            onClick = { previewTab = tid }
                            +labelText
                        }
                    }
                }
                button {
                    css {
                        padding = Padding(3.px, 8.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_950)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 10.px
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        window.navigator.clipboard.writeText(previewText)
                        copiedPreview = true
                        window.setTimeout({ copiedPreview = false }, 1500)
                    }
                    +if (copiedPreview) "Copied!" else "Copy"
                }
            }
            pre {
                css {
                    margin = 0.px
                    padding = 10.px
                    background = Color(VerifierColors.SLATE_950)
                    borderRadius = 8.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    maxHeight = 260.px
                    overflowY = Auto.auto
                    fontFamily = FontFamily.monospace
                    fontSize = 11.px
                    color = Color(VerifierColors.SLATE_300)
                    whiteSpace = WhiteSpace.preWrap
                    wordBreak = WordBreak.breakAll
                }
                +previewText
            }
        }

        // Manual Response Verifier Drawer
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 12.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 8.px
            }
            button {
                css {
                    textAlign = TextAlign.start
                    background = Color("transparent")
                    border = None.none
                    color = Color(VerifierColors.SLATE_300)
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                }
                onClick = { showManualDrawer = !showManualDrawer }
                +if (showManualDrawer) "▼ Hide Manual Response Verifier" else "▶ Verify Pasted Response (JWE / VP Token / direct_post)"
            }
            if (showManualDrawer) {
                textarea {
                    value = manualInput
                    placeholder = """Paste { "response": "..." }, { "vp_token": { ... } }, compact JWE, or response=..."""
                    onChange = { manualInput = it.target.value }
                    css {
                        width = 100.pct
                        minHeight = 90.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 8.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                    }
                }
                button {
                    css {
                        alignSelf = web.cssom.AlignSelf.flexEnd
                        padding = Padding(6.px, 12.px)
                        borderRadius = 6.px
                        border = None.none
                        background = Color(VerifierColors.BLUE_600)
                        color = Color("#ffffff")
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    disabled = manualInput.isBlank()
                    onClick = { props.onVerifyManualResponse(manualInput) }
                    +"Decrypt & Verify Against Preview Request"
                }
            }
        }
    }
}

private fun buildPreviewText(
    tab: String,
    draft: OpenId4VpRequestDraft,
    previewRequest: AuthorizationRequest?,
    previewTranscriptHex: String,
    previewError: String,
): String {
    if (previewRequest == null) {
        return previewError.ifEmpty { "Configuring request preview..." }
    }
    return try {
        when (tab) {
            "claims" -> prettyPreviewJson.encodeToString(JsonObject.serializer(), previewRequest.toJson())
            "jwt" -> {
                val jwt = previewRequest.requestJwt ?: return "Request is unsigned or multisigned."
                val parts = jwt.split('.')
                val headerPretty = parts.getOrNull(0)?.let { decodeB64UrlJsonPretty(it) } ?: "{}"
                val payloadPretty = parts.getOrNull(1)?.let { decodeB64UrlJsonPretty(it) } ?: "{}"
                "=== JOSE Header ===\n$headerPretty\n\n=== Claims Payload ===\n$payloadPretty\n\n=== Compact JWS ===\n$jwt"
            }
            "transcript" -> if (previewTranscriptHex.isEmpty()) {
                "Not applicable (no mdoc credential queries)."
            } else if (draft.encryptResponse && draft.responseEncryptionKeys.size > 1) {
                "// Preview SessionTranscript shown for key #1 (live verification binds to whichever jwks key the wallet selects)\n$previewTranscriptHex"
            } else {
                previewTranscriptHex
            }
            else -> {
                if (draft.transportMode == OpenId4VpTransportMode.W3C_DC_API) {
                    if (!previewRequest.responseMode.isDcApi) {
                        "Updating request preview..."
                    } else {
                        val w3cObj = buildJsonObject {
                            putJsonObject("digital") {
                                putJsonArray("requests") {
                                    add(previewRequest.toDcApiRequest())
                                }
                            }
                        }
                        prettyPreviewJson.encodeToString(JsonObject.serializer(), w3cObj)
                    }
                } else {
                    if (!previewRequest.responseMode.isDirectPost) {
                        "Updating request preview..."
                    } else {
                        val cleanScheme = validateOpenId4VpScheme(draft.uriScheme) ?: "openid4vp"
                        val previewHttpsOrigin = if (window.location.origin.startsWith("https://", ignoreCase = true)) {
                            window.location.origin
                        } else {
                            "https://${window.location.host.ifBlank { "verifier.example.org" }}"
                        }
                        when (draft.uriRequestPassingMode) {
                            OpenId4VpUriRequestPassingMode.BY_VALUE -> {
                                val uri = runCatching { buildByValueOpenId4VpUri(previewRequest, cleanScheme) }
                                    .getOrElse { "Error building request= URI: ${it.message}" }
                                "Preview Launch URI (live session embeds fresh response_uri):\n$uri"
                            }
                            else -> {
                                val sampleRequestUri = "$previewHttpsOrigin/api/openid4vp/s/preview-session/request"
                                val uri = previewRequest.buildAuthorizationRequestUri(
                                    requestUri = sampleRequestUri,
                                    requestUriMethod = draft.uriRequestPassingMode.requestUriMethod,
                                    scheme = cleanScheme,
                                )
                                "Preview Launch URI (live session allocates unique session ID):\n$uri"
                            }
                        }
                    }
                }
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        "Preview unavailable: ${e.message ?: e.toString()}"
    }
}

private fun decodeB64UrlJsonPretty(part: String): String = try {
    val decoded = part.fromBase64Url().decodeToString()
    val obj = Json.parseToJsonElement(decoded) as? JsonObject ?: return decoded
    prettyPreviewJson.encodeToString(JsonObject.serializer(), obj)
} catch (_: Exception) {
    part
}

private fun ChildrenBuilder.renderResponseEncryptionKeysEditor(
    draft: OpenId4VpRequestDraft,
    supportedCurves: List<EcCurve>,
    supportedResponseAlgs: List<Algorithm>,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
) {
    val keys = draft.responseEncryptionKeys
    val canAdd = keys.size < MAX_OPENID4VP_ENCRYPTION_KEYS

    div {
        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
        span {
            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
            +"Response Encryption Keys (jwks)"
        }
        button {
            disabled = !canAdd
            css {
                padding = Padding(3.px, 8.px)
                borderRadius = 6.px
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                background = Color(VerifierColors.SLATE_900)
                color = Color(if (canAdd) VerifierColors.SKY_400 else VerifierColors.SLATE_600)
                fontSize = 11.px
                cursor = if (canAdd) Cursor.pointer else Cursor.notAllowed
            }
            onClick = {
                if (canAdd) {
                    val usedKids = keys.map { it.kid.trim() }.filter { it.isNotEmpty() }.toSet()
                    var n = keys.size + 1
                    while ("enc-$n" in usedKids) {
                        n++
                    }
                    val nextCurve = supportedCurves.firstOrNull { c ->
                        keys.none { it.alg == Algorithm.ECDH_ES && it.curve == c }
                    } ?: supportedCurves.first()
                    val added = OpenId4VpResponseEncryptionKeyDraft(
                        id = "enc_key_${n}_${keys.size + 1}",
                        curve = nextCurve,
                        kid = "enc-$n",
                        alg = Algorithm.ECDH_ES,
                    )
                    onChangeDraft(draft.copy(responseEncryptionKeys = keys + added))
                }
            }
            +"+ Add Key"
        }
    }

    keys.forEachIndexed { idx, keyDraft ->
        val algOptions = if (keyDraft.alg in supportedResponseAlgs) {
            supportedResponseAlgs
        } else {
            listOf(keyDraft.alg) + supportedResponseAlgs
        }
        div {
            key = keyDraft.id
            css {
                display = Display.flex
                alignItems = AlignItems.center
                gap = 6.px
                flexWrap = FlexWrap.wrap
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 6.px
                padding = Padding(5.px, 7.px)
            }
            span {
                css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                +"#${idx + 1}"
            }
            select {
                title = "JWE response encryption algorithm (alg)"
                value = keyDraft.alg.joseAlgorithmIdentifier ?: keyDraft.alg.name
                onChange = { ev ->
                    val chosen = algOptions.find { (it.joseAlgorithmIdentifier ?: it.name) == ev.target.value }
                        ?: Algorithm.ECDH_ES
                    val nextCurve = if (chosen == Algorithm.ECDH_ES) {
                        if (keyDraft.curve in supportedCurves) keyDraft.curve else supportedCurves.first()
                    } else {
                        val kemCurve = chosen.hpkeCipherSuite?.kem?.let(::hpkeKemCurve)
                        if (kemCurve != null && kemCurve in supportedCurves) kemCurve else keyDraft.curve
                    }
                    val next = keys.toMutableList()
                    next[idx] = keyDraft.copy(alg = chosen, curve = nextCurve)
                    onChangeDraft(draft.copy(responseEncryptionKeys = next))
                }
                css {
                    flex = web.cssom.Flex(web.cssom.number(1.5), web.cssom.number(1.0), 170.px)
                    minWidth = 0.px
                    maxWidth = 100.pct
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 5.px
                    padding = Padding(3.px, 6.px)
                    color = Color(VerifierColors.SLATE_100)
                    fontSize = 11.px
                }
                algOptions.forEach { alg ->
                    val optValue = alg.joseAlgorithmIdentifier ?: alg.name
                    option {
                        key = optValue
                        value = optValue
                        +formatOpenId4VpResponseEncryptionAlgLabel(alg)
                    }
                }
            }
            if (keyDraft.alg == Algorithm.ECDH_ES) {
                select {
                    title = "ECDH-ES elliptic curve"
                    value = keyDraft.curve.name
                    onChange = { ev ->
                        val curve = EcCurve.valueOf(ev.target.value)
                        val next = keys.toMutableList()
                        next[idx] = keyDraft.copy(curve = curve)
                        onChangeDraft(draft.copy(responseEncryptionKeys = next))
                    }
                    css {
                        minWidth = 0.px
                        maxWidth = 100.pct
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 5.px
                        padding = Padding(3.px, 6.px)
                        color = Color(VerifierColors.SLATE_100)
                        fontSize = 11.px
                    }
                    supportedCurves.forEach { c ->
                        option { value = c.name; +"Curve: ${c.jwkName}" }
                    }
                }
            } else {
                val modeBadge = if (keyDraft.alg.isJoseHpkeIntegrated) "Integrated" else "Key Enc"
                val kemAlg = keyDraft.alg.hpkeCipherSuite?.kem?.let(::hpkeKemAlgorithm)
                val pqBadge = when {
                    kemAlg?.isHybridKem == true -> "PQ/T"
                    kemAlg?.isMlKem == true -> "PQ"
                    else -> null
                }
                badgeChip(
                    text = if (pqBadge != null) "$pqBadge • $modeBadge" else modeBadge,
                    bgHex = if (pqBadge != null) "#312e81" else "#0c4a6e",
                    fgHex = if (pqBadge != null) "#c7d2fe" else "#bae6fd",
                )
            }
            input {
                type = "text".unsafeCast<InputType>()
                value = keyDraft.kid
                placeholder = "kid (opt)"
                title = "JWK kid (leave blank to omit kid)"
                onChange = { ev ->
                    val next = keys.toMutableList()
                    next[idx] = keyDraft.copy(kid = ev.target.value)
                    onChangeDraft(draft.copy(responseEncryptionKeys = next))
                }
                css {
                    flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 80.px)
                    minWidth = 0.px
                    maxWidth = 100.pct
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 5.px
                    padding = Padding(3.px, 6.px)
                    color = Color(VerifierColors.SLATE_100)
                    fontFamily = FontFamily.monospace
                    fontSize = 11.px
                }
            }
            if (keys.size > 1) {
                button {
                    title = "Remove encryption key"
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color("#fca5a5")
                        fontSize = 12.px
                        cursor = Cursor.pointer
                        padding = Padding(2.px, 5.px)
                    }
                    onClick = {
                        onChangeDraft(draft.copy(responseEncryptionKeys = keys.filterIndexed { i, _ -> i != idx }))
                    }
                    +"×"
                }
            }
        }
    }

    if (keys.size > 1) {
        span {
            css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
            +"Wallets may choose any compatible key in jwks.keys (key order has no normative preference per RFC 7517 / OpenID4VP 1.0/1.1); verification decrypts and binds SessionTranscript to whichever key the wallet selects."
        }
    }
}

private fun ChildrenBuilder.renderClientMetadataDisclosureSection(
    draft: OpenId4VpRequestDraft,
    showClientMetadata: Boolean,
    onToggleClientMetadata: () -> Unit,
    showMsoMdocConfig: Boolean,
    onToggleMsoMdocConfig: () -> Unit,
    showMsoMdocZkConfig: Boolean,
    onToggleMsoMdocZkConfig: () -> Unit,
    showSdJwtConfig: Boolean,
    onToggleSdJwtConfig: () -> Unit,
    supportedEncAlgs: List<String>,
    supportedCoseAlgs: List<Int>,
    supportedJoseAlgs: List<String>,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
) {
    val cm = draft.clientMetadata
    val isDefault = isDefaultOpenId4VpClientMetadata(cm)
    val allIntegratedHpke = draft.encryptResponse && allOpenId4VpKeysAreHpkeIntegrated(draft.responseEncryptionKeys)
    val encSummary = when {
        !draft.encryptResponse -> "enc: off"
        allIntegratedHpke -> "enc: omitted (HPKE Integrated)"
        else -> "enc: ${cm.encryptedResponseEncValues.size}/${supportedEncAlgs.size}"
    }
    val vpSummary = if (cm.autoScopeVpFormats) "vp_formats: auto" else "vp_formats: custom"

    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 8.px
            padding = 10.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 8.px
        }

        button {
            css {
                width = 100.pct
                textAlign = TextAlign.start
                background = Color("transparent")
                border = None.none
                padding = 0.px
                cursor = Cursor.pointer
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 6.px
            }
            onClick = { onToggleClientMetadata() }
            span {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"${if (showClientMetadata) "▼" else "▶"} Client Metadata (client_metadata)"
                }
                span {
                    css {
                        background = Color(if (isDefault) "#064e3b" else "#78350f")
                        color = Color(if (isDefault) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                        padding = Padding(2.px, 7.px)
                        borderRadius = 999.px
                        fontSize = 10.px
                        fontWeight = FontWeight.bold
                    }
                    +if (isDefault) "Default (All Algs)" else "Customized"
                }
            }
            span {
                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                +"$encSummary • $vpSummary"
            }
        }

        if (showClientMetadata) {
            if (!isDefault) {
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.AMBER_400) }
                        +"Custom client_metadata overrides active."
                    }
                    button {
                        css {
                            padding = Padding(3.px, 8.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 10.px
                            cursor = Cursor.pointer
                        }
                        onClick = { onChangeDraft(draft.copy(clientMetadata = OpenId4VpClientMetadataDraft())) }
                        +"Reset to Full Defaults"
                    }
                }
            }

            // 1. encrypted_response_enc_values_supported
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    span {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                        +"JWE Content Encryption (encrypted_response_enc_values_supported)"
                    }
                    if (draft.encryptResponse && !allIntegratedHpke) {
                        button {
                            css {
                                padding = Padding(2.px, 7.px)
                                borderRadius = 5.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                background = Color(VerifierColors.SLATE_950)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 10.px
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                onChangeDraft(
                                    draft.copy(clientMetadata = cm.copy(encryptedResponseEncValues = supportedEncAlgs))
                                )
                            }
                            +"All"
                        }
                    }
                }
                if (!draft.encryptResponse) {
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Enable JWE response encryption above to advertise encrypted_response_enc_values_supported."
                    }
                } else if (allIntegratedHpke) {
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SKY_400) }
                        +"Omitted per OpenID4VP 1.1 Section 5.1 because all configured encryption keys use JOSE-HPKE Integrated Encryption (AEAD is fixed by the HPKE cipher suite)."
                    }
                } else {
                    val allEncOptions = (supportedEncAlgs + cm.encryptedResponseEncValues).distinct()
                    div {
                        css { display = Display.flex; gap = 5.px; flexWrap = FlexWrap.wrap }
                        allEncOptions.forEach { enc ->
                            val included = enc in cm.encryptedResponseEncValues
                            val isOnly = included && cm.encryptedResponseEncValues.size == 1
                            button {
                                key = "enc-alg-$enc"
                                title = if (isOnly) {
                                    "At least one JWE 'enc' algorithm must remain selected"
                                } else {
                                    "Toggle JWE content encryption algorithm $enc"
                                }
                                css {
                                    padding = Padding(2.px, 7.px)
                                    borderRadius = 5.px
                                    border = Border(1.px, LineStyle.solid, Color(if (included) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                                    background = Color(if (included) "#0c4a6e" else VerifierColors.SLATE_950)
                                    color = Color(if (included) "#e0f2fe" else VerifierColors.SLATE_400)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 10.px
                                    cursor = if (isOnly) Cursor.default else Cursor.pointer
                                }
                                onClick = {
                                    if (!isOnly) {
                                        val next = if (included) {
                                            cm.encryptedResponseEncValues.filterNot { it == enc }
                                        } else {
                                            allEncOptions.filter { it == enc || it in cm.encryptedResponseEncValues }
                                        }
                                        onChangeDraft(draft.copy(clientMetadata = cm.copy(encryptedResponseEncValues = next)))
                                    }
                                }
                                +if (included) "✓ $enc" else enc
                            }
                        }
                    }
                }
            }

            // 2. vp_formats_supported
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    span {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                        +"Supported VP Formats & Algorithms (vp_formats_supported)"
                    }
                    label {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 5.px; fontSize = 10.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = cm.autoScopeVpFormats
                            onChange = { ev ->
                                onChangeDraft(draft.copy(clientMetadata = cm.copy(autoScopeVpFormats = ev.target.checked)))
                            }
                        }
                        +"Auto-scope formats to DCQL query"
                    }
                }

                val queriedMdoc = draft.credentials.any { it.format == OpenId4VpCredentialFormat.MSO_MDOC }
                val queriedMdocZk = draft.credentials.any { it.format == OpenId4VpCredentialFormat.MSO_MDOC_ZK }
                val queriedSdJwt = draft.credentials.any { it.format == OpenId4VpCredentialFormat.DC_SD_JWT }
                val fallbackActive = !queriedMdoc && !queriedMdocZk && !queriedSdJwt && cm.otherFormats.isEmpty()
                val mdocActive = if (cm.autoScopeVpFormats) queriedMdoc || fallbackActive else cm.includeMsoMdoc
                val mdocZkActive = if (cm.autoScopeVpFormats) queriedMdocZk else cm.includeMsoMdocZk
                val sdJwtActive = if (cm.autoScopeVpFormats) queriedSdJwt || fallbackActive else cm.includeSdJwtVc
                val manualCount = listOf(cm.includeMsoMdoc, cm.includeMsoMdocZk, cm.includeSdJwtVc).count { it } + cm.otherFormats.size

                fun algCountSummary(label: String, list: List<*>?, total: Int): String =
                    "$label: ${list?.let { "${it.size}/$total" } ?: "any"}"

                // mso_mdoc
                renderVpFormatSubDisclosure(
                    formatName = "mso_mdoc",
                    expanded = showMsoMdocConfig,
                    onToggleExpanded = onToggleMsoMdocConfig,
                    autoScoped = cm.autoScopeVpFormats,
                    activeInRequest = mdocActive,
                    includeChecked = cm.includeMsoMdoc,
                    disableUncheck = cm.includeMsoMdoc && manualCount <= 1,
                    onToggleInclude = { checked ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(includeMsoMdoc = checked)))
                    },
                    summary = "${algCountSummary("issuer", cm.msoMdoc.issuerAuthAlgValues, supportedCoseAlgs.size)} • ${algCountSummary("device", cm.msoMdoc.deviceAuthAlgValues, supportedCoseAlgs.size)}",
                ) {
                    renderAlgorithmAllowlistEditor(
                        fieldLabel = "issuerauth_alg_values",
                        selectedValues = cm.msoMdoc.issuerAuthAlgValues,
                        allSupportedValues = supportedCoseAlgs,
                        formatItemLabel = ::formatCoseAlgorithmLabel,
                    ) { next ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(msoMdoc = cm.msoMdoc.copy(issuerAuthAlgValues = next))))
                    }
                    renderAlgorithmAllowlistEditor(
                        fieldLabel = "deviceauth_alg_values",
                        selectedValues = cm.msoMdoc.deviceAuthAlgValues,
                        allSupportedValues = supportedCoseAlgs,
                        formatItemLabel = ::formatCoseAlgorithmLabel,
                    ) { next ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(msoMdoc = cm.msoMdoc.copy(deviceAuthAlgValues = next))))
                    }
                }

                // mso_mdoc_zk
                renderVpFormatSubDisclosure(
                    formatName = "mso_mdoc_zk",
                    expanded = showMsoMdocZkConfig,
                    onToggleExpanded = onToggleMsoMdocZkConfig,
                    autoScoped = cm.autoScopeVpFormats,
                    activeInRequest = mdocZkActive,
                    includeChecked = cm.includeMsoMdocZk,
                    disableUncheck = cm.includeMsoMdocZk && manualCount <= 1,
                    onToggleInclude = { checked ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(includeMsoMdocZk = checked)))
                    },
                    summary = "${algCountSummary("issuer", cm.msoMdocZk.issuerAuthAlgValues, supportedCoseAlgs.size)} • ${algCountSummary("device", cm.msoMdocZk.deviceAuthAlgValues, supportedCoseAlgs.size)}",
                ) {
                    renderAlgorithmAllowlistEditor(
                        fieldLabel = "issuerauth_alg_values",
                        selectedValues = cm.msoMdocZk.issuerAuthAlgValues,
                        allSupportedValues = supportedCoseAlgs,
                        formatItemLabel = ::formatCoseAlgorithmLabel,
                    ) { next ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(msoMdocZk = cm.msoMdocZk.copy(issuerAuthAlgValues = next))))
                    }
                    renderAlgorithmAllowlistEditor(
                        fieldLabel = "deviceauth_alg_values",
                        selectedValues = cm.msoMdocZk.deviceAuthAlgValues,
                        allSupportedValues = supportedCoseAlgs,
                        formatItemLabel = ::formatCoseAlgorithmLabel,
                    ) { next ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(msoMdocZk = cm.msoMdocZk.copy(deviceAuthAlgValues = next))))
                    }
                    if (cm.msoMdocZk.deviceAuthAlgValues != null) {
                        span {
                            css { fontSize = 10.px; color = Color(VerifierColors.AMBER_400) }
                            +"Note: ZKP documents do not expose deviceAuth algorithm metadata, so Multipaz verifiers fail closed when deviceauth_alg_values is restricted on mso_mdoc_zk."
                        }
                    }
                }

                // dc+sd-jwt
                renderVpFormatSubDisclosure(
                    formatName = "dc+sd-jwt",
                    expanded = showSdJwtConfig,
                    onToggleExpanded = onToggleSdJwtConfig,
                    autoScoped = cm.autoScopeVpFormats,
                    activeInRequest = sdJwtActive,
                    includeChecked = cm.includeSdJwtVc,
                    disableUncheck = cm.includeSdJwtVc && manualCount <= 1,
                    onToggleInclude = { checked ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(includeSdJwtVc = checked)))
                    },
                    summary = "${algCountSummary("sd-jwt", cm.sdJwtVc.sdJwtAlgValues, supportedJoseAlgs.size)} • ${algCountSummary("kb-jwt", cm.sdJwtVc.kbJwtAlgValues, supportedJoseAlgs.size)}",
                ) {
                    renderAlgorithmAllowlistEditor(
                        fieldLabel = "sd-jwt_alg_values",
                        selectedValues = cm.sdJwtVc.sdJwtAlgValues,
                        allSupportedValues = supportedJoseAlgs,
                        formatItemLabel = { it },
                    ) { next ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(sdJwtVc = cm.sdJwtVc.copy(sdJwtAlgValues = next))))
                    }
                    renderAlgorithmAllowlistEditor(
                        fieldLabel = "kb-jwt_alg_values",
                        selectedValues = cm.sdJwtVc.kbJwtAlgValues,
                        allSupportedValues = supportedJoseAlgs,
                        formatItemLabel = { it },
                    ) { next ->
                        onChangeDraft(draft.copy(clientMetadata = cm.copy(sdJwtVc = cm.sdJwtVc.copy(kbJwtAlgValues = next))))
                    }
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderVpFormatSubDisclosure(
    formatName: String,
    expanded: Boolean,
    onToggleExpanded: () -> Unit,
    autoScoped: Boolean,
    activeInRequest: Boolean,
    includeChecked: Boolean,
    disableUncheck: Boolean,
    onToggleInclude: (Boolean) -> Unit,
    summary: String,
    content: ChildrenBuilder.() -> Unit,
) {
    div {
        key = "vp-fmt-$formatName"
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 6.px
            padding = 7.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
        }
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                button {
                    css {
                        background = Color("transparent")
                        border = None.none
                        padding = 0.px
                        color = Color(VerifierColors.SKY_400)
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { onToggleExpanded() }
                    +"${if (expanded) "▼" else "▶"} $formatName"
                }
                if (autoScoped) {
                    badgeChip(
                        text = if (activeInRequest) "active" else "not in query",
                        bgHex = if (activeInRequest) "#064e3b" else VerifierColors.SLATE_800,
                        fgHex = if (activeInRequest) VerifierColors.EMERALD_400 else VerifierColors.SLATE_400,
                    )
                } else {
                    label {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px; fontSize = 10.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = includeChecked
                            disabled = disableUncheck
                            onChange = { ev -> onToggleInclude(ev.target.checked) }
                        }
                        +"Include"
                    }
                }
            }
            span {
                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                +summary
            }
        }
        if (expanded) {
            content()
        }
    }
}

private fun <T> ChildrenBuilder.renderAlgorithmAllowlistEditor(
    fieldLabel: String,
    selectedValues: List<T>?,
    allSupportedValues: List<T>,
    formatItemLabel: (T) -> String,
    onUpdate: (List<T>?) -> Unit,
) {
    val allOptions = if (selectedValues == null) {
        allSupportedValues
    } else {
        (allSupportedValues + selectedValues).distinct()
    }
    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 5.px
            padding = 6.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 5.px
        }
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
            span {
                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                +"$fieldLabel (${selectedValues?.let { "${it.size}/${allSupportedValues.size}" } ?: "any / omitted"})"
            }
            div {
                css { display = Display.flex; gap = 4.px }
                button {
                    css {
                        padding = Padding(1.px, 6.px)
                        borderRadius = 4.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_950)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 10.px
                        cursor = Cursor.pointer
                    }
                    onClick = { onUpdate(allSupportedValues) }
                    +"All"
                }
                button {
                    css {
                        padding = Padding(1.px, 6.px)
                        borderRadius = 4.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_950)
                        color = Color(if (selectedValues == null) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300)
                        fontSize = 10.px
                        cursor = Cursor.pointer
                    }
                    onClick = { onUpdate(null) }
                    +"Omit (any)"
                }
            }
        }
        div {
            css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap }
            allOptions.forEach { item ->
                val included = selectedValues != null && item in selectedValues
                val isOnly = included && selectedValues!!.size == 1
                val itemLabel = formatItemLabel(item)
                button {
                    key = "$fieldLabel-$itemLabel"
                    title = if (isOnly) {
                        "At least one algorithm is required when restricted; click 'Omit (any)' to allow all"
                    } else {
                        "Toggle $itemLabel in $fieldLabel"
                    }
                    css {
                        padding = Padding(2.px, 6.px)
                        borderRadius = 4.px
                        border = Border(1.px, LineStyle.solid, Color(if (included) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                        background = Color(if (included) "#0c4a6e" else VerifierColors.SLATE_950)
                        color = Color(if (included) "#e0f2fe" else VerifierColors.SLATE_400)
                        fontFamily = FontFamily.monospace
                        fontSize = 10.px
                        cursor = if (isOnly) Cursor.default else Cursor.pointer
                    }
                    onClick = {
                        if (!isOnly) {
                            val next = when {
                                selectedValues == null -> listOf(item)
                                included -> selectedValues.filterNot { it == item }
                                else -> allOptions.filter { it == item || it in selectedValues }
                            }
                            onUpdate(next)
                        }
                    }
                    +if (included) "✓ $itemLabel" else itemLabel
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderAdvancedRequestParamsDisclosureSection(
    draft: OpenId4VpRequestDraft,
    expanded: Boolean,
    onToggleExpanded: () -> Unit,
    newOriginInput: String,
    onChangeNewOriginInput: (String) -> Unit,
    newOriginError: String,
    onChangeNewOriginError: (String) -> Unit,
    newClaimKeyInput: String,
    onChangeNewClaimKeyInput: (String) -> Unit,
    newClaimValueInput: String,
    onChangeNewClaimValueInput: (String) -> Unit,
    newClaimError: String,
    onChangeNewClaimError: (String) -> Unit,
    onResetTransientInputs: () -> Unit,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
) {
    val isDefault = isDefaultOpenId4VpAdvancedRequestParams(draft)
    val expSummary = if (draft.includeExpiration) "exp: ${draft.expiresInSeconds}s" else "exp: off"
    val originSummary = if (draft.expectedOrigins.isEmpty()) "origins: auto" else "origins: ${draft.expectedOrigins.size}"
    val extraSummary = if (draft.additionalClaims.isEmpty()) "" else " • extra: ${draft.additionalClaims.size}"

    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 8.px
            padding = 10.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 8.px
        }

        button {
            css {
                width = 100.pct
                textAlign = TextAlign.start
                background = Color("transparent")
                border = None.none
                padding = 0.px
                cursor = Cursor.pointer
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 6.px
            }
            onClick = { onToggleExpanded() }
            span {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"${if (expanded) "▼" else "▶"} Advanced Request Parameters"
                }
                span {
                    css {
                        background = Color(if (isDefault) "#064e3b" else "#78350f")
                        color = Color(if (isDefault) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                        padding = Padding(2.px, 7.px)
                        borderRadius = 999.px
                        fontSize = 10.px
                        fontWeight = FontWeight.bold
                    }
                    +if (isDefault) "Default" else "Customized"
                }
            }
            span {
                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                +"$expSummary • $originSummary$extraSummary"
            }
        }

        if (expanded) {
            if (!isDefault) {
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.AMBER_400) }
                        +"Custom request parameters active."
                    }
                    button {
                        css {
                            padding = Padding(3.px, 8.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 10.px
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            onResetTransientInputs()
                            onChangeDraft(
                                draft.copy(
                                    includeExpiration = true,
                                    expiresInSeconds = 300,
                                    audience = "https://self-issued.me/v2",
                                    expectedOrigins = emptyList(),
                                    additionalClaims = emptyMap(),
                                )
                            )
                        }
                        +"Reset to Defaults"
                    }
                }
            }

            // 1. Signed Request Object Claims (exp, aud)
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                    +"Request Object Lifetime & Audience (exp, aud)"
                }
                if (draft.transportMode == OpenId4VpTransportMode.W3C_DC_API &&
                    draft.authMode == OpenId4VpRequestAuthMode.UNSIGNED
                ) {
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Note: exp, aud, and expected_origins apply only to signed or multisigned Request Objects."
                    }
                }
                div {
                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    label {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 5.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = draft.includeExpiration
                            onChange = { ev -> onChangeDraft(draft.copy(includeExpiration = ev.target.checked)) }
                        }
                        +"Include exp (seconds):"
                    }
                    if (draft.includeExpiration) {
                        input {
                            type = "number".unsafeCast<InputType>()
                            title = "Request Object expiration in seconds"
                            asDynamic().min = "30"
                            asDynamic().max = "86400"
                            value = draft.expiresInSeconds.toString()
                            onChange = { ev ->
                                val parsed = ev.target.value.trim().toIntOrNull()
                                if (parsed != null && parsed > 0) {
                                    onChangeDraft(draft.copy(expiresInSeconds = parsed))
                                }
                            }
                            css {
                                width = 85.px
                                background = Color(VerifierColors.SLATE_950)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 5.px
                                padding = Padding(3.px, 6.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    span {
                        css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                        +"Audience (aud):"
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        title = "Request Object audience (aud)"
                        placeholder = "Omit aud if blank"
                        value = draft.audience
                        onChange = { ev -> onChangeDraft(draft.copy(audience = ev.target.value)) }
                        css {
                            flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 140.px)
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 5.px
                            padding = Padding(3.px, 6.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontFamily = FontFamily.monospace
                            fontSize = 11.px
                        }
                    }
                }
            }

            // 2. expected_origins (signed DC API)
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                    +"Expected Origins (expected_origins)"
                }
                if (draft.expectedOrigins.isEmpty()) {
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Auto: defaults to current browser origin on signed DC API requests."
                    }
                } else {
                    div {
                        css { display = Display.flex; gap = 5.px; flexWrap = FlexWrap.wrap }
                        draft.expectedOrigins.forEachIndexed { oIdx, originStr ->
                            span {
                                key = "origin-$oIdx-$originStr"
                                css {
                                    display = Display.flex
                                    alignItems = AlignItems.center
                                    gap = 5.px
                                    background = Color("#0c4a6e")
                                    color = Color("#e0f2fe")
                                    padding = Padding(2.px, 7.px)
                                    borderRadius = 5.px
                                    fontFamily = FontFamily.monospace
                                    fontSize = 10.px
                                }
                                +originStr
                                button {
                                    title = "Remove expected origin"
                                    css {
                                        background = Color("transparent")
                                        border = None.none
                                        color = Color("#93c5fd")
                                        cursor = Cursor.pointer
                                        padding = 0.px
                                    }
                                    onClick = {
                                        onChangeDraft(
                                            draft.copy(
                                                expectedOrigins = draft.expectedOrigins.filterIndexed { i, _ -> i != oIdx }
                                            )
                                        )
                                    }
                                    +"×"
                                }
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                    input {
                        type = "text".unsafeCast<InputType>()
                        title = "Expected caller origin for signed DC API requests"
                        placeholder = "https://verifier.example.org"
                        value = newOriginInput
                        onChange = { ev -> onChangeNewOriginInput(ev.target.value) }
                        css {
                            flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 140.px)
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 5.px
                            padding = Padding(3.px, 6.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontFamily = FontFamily.monospace
                            fontSize = 10.px
                        }
                    }
                    button {
                        css {
                            padding = Padding(3.px, 8.px)
                            borderRadius = 5.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_950)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 10.px
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            val clean = newOriginInput.trim()
                            when {
                                clean.isEmpty() -> onChangeNewOriginError("Origin must not be blank.")
                                clean in draft.expectedOrigins -> onChangeNewOriginError("Origin is already listed.")
                                draft.expectedOrigins.size >= MAX_OPENID4VP_EXPECTED_ORIGINS ->
                                    onChangeNewOriginError("At most $MAX_OPENID4VP_EXPECTED_ORIGINS origins are supported.")
                                else -> {
                                    onChangeNewOriginInput("")
                                    onChangeDraft(draft.copy(expectedOrigins = draft.expectedOrigins + clean))
                                }
                            }
                        }
                        +"+ Add Origin"
                    }
                }
                if (newOriginError.isNotEmpty()) {
                    span {
                        css { fontSize = 10.px; color = Color("#fca5a5") }
                        +newOriginError
                    }
                }
            }

            // 3. Custom top-level Request Object claims (additionalClaims)
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                    +"Custom Top-Level Request Claims"
                }
                if (draft.additionalClaims.isNotEmpty()) {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        draft.additionalClaims.forEach { (k, v) ->
                            div {
                                key = "extra-claim-$k"
                                css {
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    gap = 6.px
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                    borderRadius = 5.px
                                    padding = Padding(3.px, 7.px)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 10.px
                                    color = Color(VerifierColors.SLATE_300)
                                    wordBreak = WordBreak.breakAll
                                }
                                +"$k = $v"
                                button {
                                    title = "Remove custom claim $k"
                                    css {
                                        background = Color("transparent")
                                        border = None.none
                                        color = Color("#fca5a5")
                                        cursor = Cursor.pointer
                                        padding = Padding(0.px, 4.px)
                                    }
                                    onClick = {
                                        onChangeDraft(draft.copy(additionalClaims = draft.additionalClaims - k))
                                    }
                                    +"×"
                                }
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                    input {
                        type = "text".unsafeCast<InputType>()
                        title = "Custom Request Object claim name"
                        placeholder = "Claim name (e.g. verifier_info)"
                        value = newClaimKeyInput
                        onChange = { ev -> onChangeNewClaimKeyInput(ev.target.value) }
                        css {
                            width = 140.px
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 5.px
                            padding = Padding(3.px, 6.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontFamily = FontFamily.monospace
                            fontSize = 10.px
                        }
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        title = "Custom Request Object claim JSON value"
                        placeholder = """JSON value (e.g. "hello", 123, [{}])"""
                        value = newClaimValueInput
                        onChange = { ev -> onChangeNewClaimValueInput(ev.target.value) }
                        css {
                            flex = web.cssom.Flex(web.cssom.number(1.0), web.cssom.number(1.0), 120.px)
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 5.px
                            padding = Padding(3.px, 6.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontFamily = FontFamily.monospace
                            fontSize = 10.px
                        }
                    }
                    button {
                        css {
                            padding = Padding(3.px, 8.px)
                            borderRadius = 5.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_950)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 10.px
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            val cleanKey = newClaimKeyInput.trim()
                            when {
                                cleanKey.isEmpty() -> onChangeNewClaimError("Claim name must not be blank.")
                                cleanKey in OPENID4VP_STANDARD_CLAIM_NAMES ->
                                    onChangeNewClaimError("'$cleanKey' is a standard claim configured via typed fields.")
                                cleanKey !in draft.additionalClaims && draft.additionalClaims.size >= MAX_OPENID4VP_ADDITIONAL_CLAIMS ->
                                    onChangeNewClaimError("At most $MAX_OPENID4VP_ADDITIONAL_CLAIMS custom claims are supported.")
                                else -> {
                                    try {
                                        val parsedVal = parseOpenId4VpAdditionalClaimValue(newClaimValueInput)
                                        onResetTransientInputs()
                                        onChangeDraft(
                                            draft.copy(additionalClaims = draft.additionalClaims + (cleanKey to parsedVal))
                                        )
                                    } catch (e: Exception) {
                                        onChangeNewClaimError(e.message ?: "Invalid JSON claim value")
                                    }
                                }
                            }
                        }
                        +"+ Add Claim"
                    }
                }
                if (newClaimError.isNotEmpty()) {
                    span {
                        css { fontSize = 10.px; color = Color("#fca5a5") }
                        +newClaimError
                    }
                }
            }
        }
    }
}
