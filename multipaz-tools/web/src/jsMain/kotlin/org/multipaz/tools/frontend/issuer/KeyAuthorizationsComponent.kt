@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import csstype.PropertiesBuilder
import emotion.react.css
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.useState
import web.cssom.AlignItems
import web.cssom.AlignSelf
import web.cssom.Border
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Padding
import web.cssom.WordBreak
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.ButtonType
import web.html.HTMLInputElement
import web.html.InputType

private const val ISO_18013_TX_NS = "org.iso.transactiondata"
private const val ISO_23220_5_CHV_1_NS = "org.iso.23220.5.1"
private const val ISO_23220_5_CHV_1_ELEMENT = "CHV_1"
private const val MAX_KEY_AUTH_NAMESPACES = 32
private const val MAX_KEY_AUTH_ELEMENTS_PER_NS = 64
private const val MAX_KEY_AUTH_TOTAL_ELEMENTS = 256
private const val MAX_KEY_AUTH_IDENTIFIER_LENGTH = 256

private val FALLBACK_KNOWN_MDOC_TRANSACTIONS: List<KnownMdocTransactionDto> = listOf(
    KnownMdocTransactionDto(
        identifier = "urn:eudi:sca:payment:1",
        displayName = "Payment",
        openId4VpNamespace = "urn:eudi:sca:payment:1",
    ),
    KnownMdocTransactionDto(
        identifier = "org.multipaz.transaction.ping",
        displayName = "Ping",
        openId4VpNamespace = "org.multipaz.transaction.ping",
    ),
    KnownMdocTransactionDto(
        identifier = "org.multipaz.transaction.text_acceptance",
        displayName = "Text acceptance",
        openId4VpNamespace = "org.multipaz.transaction.text_acceptance",
    ),
)

private fun defaultKeyAuthorizationsForDraft(
    draft: CredentialClaimsDraft,
    knownTransactions: List<KnownMdocTransactionDto>,
): KeyAuthorizationsDto {
    val namespaces = (listOf(ISO_18013_TX_NS) + knownTransactions.map { it.openId4VpNamespace }).distinct()
    val dataElements = if (draft.supportsPortraitEquivalence) {
        mapOf(ISO_23220_5_CHV_1_NS to listOf(ISO_23220_5_CHV_1_ELEMENT))
    } else {
        emptyMap()
    }
    return KeyAuthorizationsDto(namespaces = namespaces, dataElements = dataElements)
}

private fun keyAuthSemanticallyEqual(a: KeyAuthorizationsDto, b: KeyAuthorizationsDto): Boolean {
    if (a.namespaces.toSet() != b.namespaces.toSet()) return false
    val aMap = a.dataElements.mapValues { it.value.toSet() }
    val bMap = b.dataElements.mapValues { it.value.toSet() }
    return aMap == bMap
}

private fun validateIdentifier(raw: String, label: String): Pair<String?, String?> {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return null to "$label must not be blank."
    if (trimmed.length > MAX_KEY_AUTH_IDENTIFIER_LENGTH) {
        return null to "$label exceeds $MAX_KEY_AUTH_IDENTIFIER_LENGTH characters."
    }
    if (trimmed.any { it.code < 0x20 || it.code == 0x7F }) {
        return null to "$label must not contain control characters."
    }
    return trimmed to null
}

private fun totalElementCount(dataElements: Map<String, List<String>>): Int =
    dataElements.values.sumOf { it.size }

external interface KeyAuthorizationsProps : Props {
    var draft: CredentialClaimsDraft?
    var baselineDraft: CredentialClaimsDraft?
    var knownTransactions: List<KnownMdocTransactionDto>?
    var onDraftChanged: (CredentialClaimsDraft) -> Unit
    var compact: Boolean?
}

/**
 * Collapsible card for inspecting and customizing ISO/IEC 18013-5 §9.1.2.4 MSO
 * `deviceKeyInfo.keyAuthorizations` on key-bound ISO mdoc credentials.
 *
 * Defaults to enabling ISO 18013-5 transactions (blanket `org.iso.transactiondata`), OpenID4VP
 * transactions by their `openId4VpMdocResponseNamespace` values, and `org.iso.23220.5.1` ->
 * `CHV_1` when the credential supports portrait image equivalence.
 */
val KeyAuthorizationsComponent: FC<KeyAuthorizationsProps> = FC { props ->
    // Declare all hooks unconditionally before returning early.
    var expanded by useState(true)
    var newNamespaceInput by useState("")
    var newElemNamespaceInput by useState("")
    var newElemNameInput by useState("")
    var perNsElemInputs by useState<Map<String, String>>(emptyMap())
    var validationError by useState<String?>(null)

    val draft = props.draft ?: return@FC
    if (!draft.supportsKeyAuthorizations) return@FC

    val compact = props.compact == true
    val knownTxs = props.knownTransactions?.takeIf { it.isNotEmpty() } ?: FALLBACK_KNOWN_MDOC_TRANSACTIONS
    val defaultKeyAuth = props.baselineDraft?.keyAuthorizations
        ?: defaultKeyAuthorizationsForDraft(draft, knownTxs)
    val current = draft.keyAuthorizations ?: defaultKeyAuth
    val currentNamespaces = current.namespaces
    val currentDataElements = current.dataElements
    val totalElems = totalElementCount(currentDataElements)
    val modified = !keyAuthSemanticallyEqual(current, defaultKeyAuth)

    fun commit(next: KeyAuthorizationsDto) {
        validationError = null
        props.onDraftChanged(draft.copy(keyAuthorizations = next))
    }

    fun addBlanketNamespace(raw: String): Boolean {
        val (ns, err) = validateIdentifier(raw, "Namespace")
        if (err != null || ns == null) {
            validationError = err
            return false
        }
        if (ns in currentDataElements) {
            validationError = "Namespace '$ns' is already in dataElements (ISO/IEC 18013-5 §9.1.2.4 forbids listing a namespace in both nameSpaces and dataElements). Remove it from dataElements first."
            return false
        }
        if (ns in currentNamespaces) {
            validationError = "Namespace '$ns' is already authorized."
            return false
        }
        if (currentNamespaces.size >= MAX_KEY_AUTH_NAMESPACES) {
            validationError = "Maximum of $MAX_KEY_AUTH_NAMESPACES authorized namespaces reached."
            return false
        }
        commit(current.copy(namespaces = currentNamespaces + ns))
        return true
    }

    fun removeBlanketNamespace(ns: String) {
        commit(current.copy(namespaces = currentNamespaces.filterNot { it == ns }))
    }

    fun addDataElement(rawNs: String, rawElem: String): Boolean {
        val (ns, nsErr) = validateIdentifier(rawNs, "Namespace")
        if (nsErr != null || ns == null) {
            validationError = nsErr
            return false
        }
        val (elem, elemErr) = validateIdentifier(rawElem, "Element identifier")
        if (elemErr != null || elem == null) {
            validationError = elemErr
            return false
        }
        if (ns in currentNamespaces) {
            validationError = "Namespace '$ns' is already blanket-authorized in nameSpaces (ISO/IEC 18013-5 §9.1.2.4 forbids listing a namespace in both nameSpaces and dataElements). Remove it from nameSpaces first."
            return false
        }
        val existing = currentDataElements[ns].orEmpty()
        if (elem in existing) {
            validationError = "Element '$elem' is already authorized under '$ns'."
            return false
        }
        if (ns !in currentDataElements && currentDataElements.size >= MAX_KEY_AUTH_NAMESPACES) {
            validationError = "Maximum of $MAX_KEY_AUTH_NAMESPACES namespaces in dataElements reached."
            return false
        }
        if (existing.size >= MAX_KEY_AUTH_ELEMENTS_PER_NS) {
            validationError = "Maximum of $MAX_KEY_AUTH_ELEMENTS_PER_NS elements in '$ns' reached."
            return false
        }
        if (totalElems + 1 > MAX_KEY_AUTH_TOTAL_ELEMENTS) {
            validationError = "Maximum of $MAX_KEY_AUTH_TOTAL_ELEMENTS total authorized elements reached."
            return false
        }
        val nextMap = linkedMapOf<String, List<String>>()
        nextMap.putAll(currentDataElements)
        nextMap[ns] = existing + elem
        commit(current.copy(dataElements = nextMap))
        return true
    }

    fun removeDataElement(ns: String, elem: String) {
        val existing = currentDataElements[ns] ?: return
        val updated = existing.filterNot { it == elem }
        val nextMap = linkedMapOf<String, List<String>>()
        for ((k, v) in currentDataElements) {
            if (k == ns) {
                if (updated.isNotEmpty()) {
                    nextMap[k] = updated
                }
            } else {
                nextMap[k] = v
            }
        }
        commit(current.copy(dataElements = nextMap))
    }

    fun removeDataElementNamespace(ns: String) {
        val nextMap = linkedMapOf<String, List<String>>()
        for ((k, v) in currentDataElements) {
            if (k != ns) nextMap[k] = v
        }
        commit(current.copy(dataElements = nextMap))
    }

    // Derived quick-toggle states (single source of truth on currentKeyAuth)
    val chv1Blanket = ISO_23220_5_CHV_1_NS in currentNamespaces
    val chv1Elements = currentDataElements[ISO_23220_5_CHV_1_NS].orEmpty()
    val chv1Enabled = chv1Blanket || ISO_23220_5_CHV_1_ELEMENT in chv1Elements

    val isoTxMode = when {
        ISO_18013_TX_NS in currentNamespaces -> "all"
        ISO_18013_TX_NS in currentDataElements -> "specific"
        else -> "none"
    }
    val isoTxSpecificElements = currentDataElements[ISO_18013_TX_NS].orEmpty()

    fun setIsoTxMode(mode: String) {
        val nextNs = currentNamespaces.filterNot { it == ISO_18013_TX_NS }
        val nextDe = linkedMapOf<String, List<String>>()
        for ((k, v) in currentDataElements) {
            if (k != ISO_18013_TX_NS) nextDe[k] = v
        }
        when (mode) {
            "all" -> {
                if (nextNs.size >= MAX_KEY_AUTH_NAMESPACES) {
                    validationError = "Maximum of $MAX_KEY_AUTH_NAMESPACES authorized namespaces reached."
                    return
                }
                commit(KeyAuthorizationsDto(namespaces = nextNs + ISO_18013_TX_NS, dataElements = nextDe))
            }
            "specific" -> {
                val seedElems = isoTxSpecificElements.ifEmpty { knownTxs.map { it.identifier } }
                if (seedElems.isNotEmpty()) {
                    nextDe[ISO_18013_TX_NS] = seedElems
                }
                commit(KeyAuthorizationsDto(namespaces = nextNs, dataElements = nextDe))
            }
            else -> commit(KeyAuthorizationsDto(namespaces = nextNs, dataElements = nextDe))
        }
    }

    fun toggleChv1(checked: Boolean) {
        if (checked) {
            if (chv1Blanket || ISO_23220_5_CHV_1_ELEMENT in chv1Elements) return
            addDataElement(ISO_23220_5_CHV_1_NS, ISO_23220_5_CHV_1_ELEMENT)
        } else {
            if (chv1Blanket) {
                removeBlanketNamespace(ISO_23220_5_CHV_1_NS)
            } else {
                removeDataElement(ISO_23220_5_CHV_1_NS, ISO_23220_5_CHV_1_ELEMENT)
            }
        }
    }

    fun toggleOpenId4VpNamespace(txNs: String, checked: Boolean) {
        val nextNs = currentNamespaces.filterNot { it == txNs }
        val nextDe = linkedMapOf<String, List<String>>()
        for ((k, v) in currentDataElements) {
            if (k != txNs) nextDe[k] = v
        }
        if (checked) {
            if (nextNs.size >= MAX_KEY_AUTH_NAMESPACES) {
                validationError = "Maximum of $MAX_KEY_AUTH_NAMESPACES authorized namespaces reached."
                return
            }
            commit(KeyAuthorizationsDto(namespaces = nextNs + txNs, dataElements = nextDe))
        } else {
            commit(KeyAuthorizationsDto(namespaces = nextNs, dataElements = nextDe))
        }
    }

    val summaryLabel = if (currentNamespaces.isEmpty() && currentDataElements.isEmpty()) {
        "None (empty)"
    } else {
        val nsWord = if (currentNamespaces.size == 1) "namespace" else "namespaces"
        val elemWord = if (totalElems == 1) "element" else "elements"
        "${currentNamespaces.size} $nsWord \u00b7 $totalElems $elemWord"
    }

    div {
        css {
            background = Color("#1e293b")
            border = Border(
                1.px,
                LineStyle.solid,
                Color(if (modified) "#d97706" else if (expanded) "#3b82f6" else "#334155"),
            )
            borderRadius = 12.px
            padding = if (compact) 12.px else 16.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
        }

        // Accordion header
        div {
            key = "ka-header"
            css {
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 8.px
                cursor = Cursor.pointer
            }
            onClick = { expanded = !expanded }
            div {
                css {
                    display = Display.flex
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 8.px
                }
                span {
                    css { fontSize = 13.px; color = Color("#94a3b8") }
                    +(if (expanded) "\u25be" else "\u25b8")
                }
                span {
                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +"Key Authorizations (MSO)"
                }
                span {
                    css {
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        padding = Padding(2.px, 8.px)
                        borderRadius = 999.px
                        background = Color("#0f172a")
                        color = Color(if (currentNamespaces.isEmpty() && currentDataElements.isEmpty()) "#fca5a5" else "#93c5fd")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                    }
                    +summaryLabel
                }
                if (modified) {
                    span {
                        css {
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            padding = Padding(2.px, 8.px)
                            borderRadius = 999.px
                            background = Color("rgba(217, 119, 6, 0.2)")
                            color = Color("#fcd34d")
                            border = Border(1.px, LineStyle.solid, Color("#d97706"))
                        }
                        +"Modified"
                    }
                }
            }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                if (currentNamespaces.isNotEmpty() || currentDataElements.isNotEmpty()) {
                    button {
                        type = "button".unsafeCast<ButtonType>()
                        css {
                            keyAuthButtonStyle()
                            color = Color("#fca5a5")
                            borderColor = Color("#7f1d1d")
                        }
                        onClick = { e ->
                            e.stopPropagation()
                            commit(KeyAuthorizationsDto(emptyList(), emptyMap()))
                        }
                        +"Clear all"
                    }
                }
                if (modified) {
                    button {
                        type = "button".unsafeCast<ButtonType>()
                        css { keyAuthButtonStyle() }
                        onClick = { e ->
                            e.stopPropagation()
                            commit(defaultKeyAuth)
                        }
                        +"Reset defaults"
                    }
                }
            }
        }

        if (!expanded) return@div

        // Inline validation message
        if (validationError != null) {
            div {
                key = "ka-error"
                css {
                    background = Color("rgba(220, 38, 38, 0.15)")
                    border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                    borderRadius = 8.px
                    padding = Padding(8.px, 12.px)
                    fontSize = 12.px
                    color = Color("#fca5a5")
                }
                +validationError!!
            }
        }

        // Quick Toggles
        div {
            key = "ka-quick-toggles"
            css {
                background = Color("#0f172a")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 10.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
            }
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                +"Quick Toggles"
            }

            // Portrait image equivalence (CHV_1)
            div {
                css {
                    display = Display.flex
                    alignItems = AlignItems.center
                    justifyContent = JustifyContent.spaceBetween
                    flexWrap = FlexWrap.wrap
                    gap = 8.px
                }
                label {
                    css {
                        display = Display.flex
                        alignItems = AlignItems.center
                        gap = 8.px
                        fontSize = 13.px
                        color = Color("#f1f5f9")
                        cursor = Cursor.pointer
                    }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = chv1Enabled
                        onChange = { e -> toggleChv1(e.target.checked) }
                    }
                    span { +"Portrait Image Equivalence (" }
                    code { css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }; +"$ISO_23220_5_CHV_1_NS \u2192 $ISO_23220_5_CHV_1_ELEMENT" }
                    span { +")" }
                }
                span {
                    css {
                        fontSize = 11.px
                        padding = Padding(2.px, 8.px)
                        borderRadius = 999.px
                        background = Color(if (draft.supportsPortraitEquivalence) "#064e3b" else "#1e293b")
                        color = Color(if (draft.supportsPortraitEquivalence) "#6ee7b7" else "#94a3b8")
                        border = Border(1.px, LineStyle.solid, Color(if (draft.supportsPortraitEquivalence) "#059669" else "#475569"))
                    }
                    +(when {
                        chv1Blanket -> "Authorized via namespace"
                        draft.supportsPortraitEquivalence -> "Default on"
                        else -> "No portrait equivalence"
                    })
                }
            }

            // ISO 18013-5 Transactions (org.iso.transactiondata)
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }; +"ISO 18013-5 Transactions" }
                    code { css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }; +ISO_18013_TX_NS }
                }
                div {
                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                    listOf(
                        "all" to "All (blanket namespace)",
                        "specific" to "Specific transactions",
                        "none" to "None",
                    ).forEach { (mode, labelText) ->
                        val active = isoTxMode == mode
                        button {
                            key = "iso-tx-$mode"
                            type = "button".unsafeCast<ButtonType>()
                            css {
                                padding = Padding(5.px, 10.px)
                                borderRadius = 6.px
                                fontSize = 12.px
                                fontWeight = if (active) FontWeight.bold else FontWeight.normal
                                cursor = Cursor.pointer
                                background = Color(if (active) "#1d4ed8" else "#1e293b")
                                color = Color(if (active) "#ffffff" else "#cbd5e1")
                                border = Border(1.px, LineStyle.solid, Color(if (active) "#3b82f6" else "#475569"))
                            }
                            onClick = { setIsoTxMode(mode) }
                            +labelText
                        }
                    }
                }
                if (isoTxMode == "specific") {
                    div {
                        css {
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 6.px
                            padding = Padding(8.px, 10.px)
                            background = Color("#1e293b")
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                        }
                        knownTxs.forEach { tx ->
                            val checked = tx.identifier in isoTxSpecificElements
                            label {
                                key = "iso-specific-${tx.identifier}"
                                css {
                                    display = Display.flex
                                    alignItems = AlignItems.center
                                    gap = 8.px
                                    fontSize = 12.px
                                    color = Color("#e2e8f0")
                                    cursor = Cursor.pointer
                                }
                                input {
                                    type = "checkbox".unsafeCast<InputType>()
                                    this.checked = checked
                                    onChange = { e ->
                                        if (e.target.checked) {
                                            addDataElement(ISO_18013_TX_NS, tx.identifier)
                                        } else {
                                            removeDataElement(ISO_18013_TX_NS, tx.identifier)
                                        }
                                    }
                                }
                                span { +tx.displayName }
                                code { css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }; +tx.identifier }
                            }
                        }
                    }
                }
            }

            // OpenID4VP Transactions
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }; +"OpenID4VP Transactions (nameSpaces)" }
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    knownTxs.forEach { tx ->
                        val isBlanket = tx.openId4VpNamespace in currentNamespaces
                        val isElemScoped = tx.openId4VpNamespace in currentDataElements
                        label {
                            key = "oid4vp-tx-${tx.openId4VpNamespace}"
                            css {
                                display = Display.flex
                                alignItems = AlignItems.center
                                flexWrap = FlexWrap.wrap
                                gap = 8.px
                                fontSize = 12.px
                                color = Color("#e2e8f0")
                                cursor = Cursor.pointer
                            }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = isBlanket
                                onChange = { e -> toggleOpenId4VpNamespace(tx.openId4VpNamespace, e.target.checked) }
                            }
                            span { +tx.displayName }
                            code { css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }; +tx.openId4VpNamespace }
                            if (isElemScoped) {
                                span {
                                    css {
                                        fontSize = 10.px
                                        padding = Padding(1.px, 6.px)
                                        borderRadius = 999.px
                                        background = Color("rgba(217, 119, 6, 0.2)")
                                        color = Color("#fcd34d")
                                        border = Border(1.px, LineStyle.solid, Color("#d97706"))
                                    }
                                    +"element-scoped"
                                }
                            }
                        }
                    }
                }
            }
        }

        // Full Custom Editor: Authorized NameSpaces
        div {
            key = "ka-namespaces"
            css {
                background = Color("#0f172a")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 10.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 8.px
            }
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                +"Authorized NameSpaces ("
                code { css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }; +"keyAuthorizations.nameSpaces" }
                +")"
            }
            if (currentNamespaces.isEmpty()) {
                span { css { fontSize = 12.px; color = Color("#64748b") }; +"No blanket-authorized namespaces." }
            } else {
                div {
                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                    currentNamespaces.forEach { ns ->
                        div {
                            key = "ns-chip-$ns"
                            css {
                                display = Display.flex
                                alignItems = AlignItems.center
                                gap = 6.px
                                padding = Padding(4.px, 8.px)
                                borderRadius = 6.px
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                            }
                            code {
                                css {
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                    color = Color("#e2e8f0")
                                    wordBreak = WordBreak.breakAll
                                }
                                +ns
                            }
                            button {
                                type = "button".unsafeCast<ButtonType>()
                                asDynamic()["aria-label"] = "Remove namespace $ns"
                                css { chipRemoveButtonStyle() }
                                onClick = { removeBlanketNamespace(ns) }
                                +"\u00d7"
                            }
                        }
                    }
                }
            }
            div {
                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 8.px; alignItems = AlignItems.center }
                input {
                    type = "text".unsafeCast<InputType>()
                    value = newNamespaceInput
                    placeholder = "e.g. org.example.custom.1"
                    asDynamic()["aria-label"] = "Custom authorized namespace"
                    css { keyAuthInputStyle(); flexGrow = number(1.0); minWidth = 180.px }
                    onChange = { newNamespaceInput = it.target.unsafeCast<HTMLInputElement>().value }
                }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    css {
                        keyAuthButtonStyle()
                        borderColor = Color("#3b82f6")
                        color = Color("#93c5fd")
                    }
                    onClick = {
                        if (addBlanketNamespace(newNamespaceInput)) {
                            newNamespaceInput = ""
                        }
                    }
                    +"+ Add namespace"
                }
            }
        }

        // Full Custom Editor: Authorized Data Elements
        div {
            key = "ka-data-elements"
            css {
                background = Color("#0f172a")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 10.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                +"Authorized Data Elements ("
                code { css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#93c5fd") }; +"keyAuthorizations.dataElements" }
                +")"
            }
            if (currentDataElements.isEmpty()) {
                span { css { fontSize = 12.px; color = Color("#64748b") }; +"No element-scoped authorizations." }
            } else {
                currentDataElements.entries.forEach { (ns, elems) ->
                    div {
                        key = "de-ns-$ns"
                        css {
                            background = Color("#1e293b")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 8.px
                            padding = 10.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 8.px
                        }
                        div {
                            css {
                                display = Display.flex
                                justifyContent = JustifyContent.spaceBetween
                                alignItems = AlignItems.center
                                flexWrap = FlexWrap.wrap
                                gap = 6.px
                            }
                            code {
                                css {
                                    fontFamily = FontFamily.monospace
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    color = Color("#93c5fd")
                                    wordBreak = WordBreak.breakAll
                                }
                                +ns
                            }
                            button {
                                type = "button".unsafeCast<ButtonType>()
                                asDynamic()["aria-label"] = "Remove data elements namespace $ns"
                                css { keyAuthButtonStyle(); color = Color("#fca5a5"); borderColor = Color("#7f1d1d") }
                                onClick = { removeDataElementNamespace(ns) }
                                +"Remove"
                            }
                        }
                        div {
                            css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                            elems.forEach { elem ->
                                div {
                                    key = "de-chip-$ns-$elem"
                                    css {
                                        display = Display.flex
                                        alignItems = AlignItems.center
                                        gap = 6.px
                                        padding = Padding(3.px, 8.px)
                                        borderRadius = 6.px
                                        background = Color("#0f172a")
                                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                                    }
                                    code {
                                        css {
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                            color = Color("#e2e8f0")
                                            wordBreak = WordBreak.breakAll
                                        }
                                        +elem
                                    }
                                    button {
                                        type = "button".unsafeCast<ButtonType>()
                                        asDynamic()["aria-label"] = "Remove element $elem from $ns"
                                        css { chipRemoveButtonStyle() }
                                        onClick = { removeDataElement(ns, elem) }
                                        +"\u00d7"
                                    }
                                }
                            }
                        }
                        div {
                            css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px; alignItems = AlignItems.center }
                            input {
                                type = "text".unsafeCast<InputType>()
                                value = perNsElemInputs[ns].orEmpty()
                                placeholder = "element_identifier"
                                asDynamic()["aria-label"] = "Add element to $ns"
                                css { keyAuthInputStyle(); flexGrow = number(1.0); minWidth = 150.px }
                                onChange = { e ->
                                    val nextVal = e.target.unsafeCast<HTMLInputElement>().value
                                    val nextInputs = LinkedHashMap(perNsElemInputs)
                                    nextInputs[ns] = nextVal
                                    perNsElemInputs = nextInputs
                                }
                            }
                            button {
                                type = "button".unsafeCast<ButtonType>()
                                css { keyAuthButtonStyle(); borderColor = Color("#3b82f6"); color = Color("#93c5fd") }
                                onClick = {
                                    if (addDataElement(ns, perNsElemInputs[ns].orEmpty())) {
                                        val nextInputs = LinkedHashMap(perNsElemInputs)
                                        nextInputs.remove(ns)
                                        perNsElemInputs = nextInputs
                                    }
                                }
                                +"+ Add"
                            }
                        }
                    }
                }
            }

            // Add new (namespace, element) pair
            div {
                css {
                    display = Display.flex
                    flexWrap = FlexWrap.wrap
                    gap = 8.px
                    alignItems = AlignItems.center
                    paddingTop = 4.px
                    borderTop = Border(1.px, LineStyle.solid, Color("#1e293b"))
                }
                input {
                    type = "text".unsafeCast<InputType>()
                    value = newElemNamespaceInput
                    placeholder = "namespace"
                    asDynamic()["aria-label"] = "New data element namespace"
                    css { keyAuthInputStyle(); flexGrow = number(1.0); minWidth = 160.px }
                    onChange = { newElemNamespaceInput = it.target.unsafeCast<HTMLInputElement>().value }
                }
                input {
                    type = "text".unsafeCast<InputType>()
                    value = newElemNameInput
                    placeholder = "element_identifier"
                    asDynamic()["aria-label"] = "New data element identifier"
                    css { keyAuthInputStyle(); flexGrow = number(1.0); minWidth = 140.px }
                    onChange = { newElemNameInput = it.target.unsafeCast<HTMLInputElement>().value }
                }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    css {
                        keyAuthButtonStyle()
                        alignSelf = AlignSelf.center
                        borderColor = Color("#3b82f6")
                        color = Color("#93c5fd")
                    }
                    onClick = {
                        if (addDataElement(newElemNamespaceInput, newElemNameInput)) {
                            newElemNamespaceInput = ""
                            newElemNameInput = ""
                        }
                    }
                    +"+ Add namespace & element"
                }
            }
        }

        // Live wire summary & note
        div {
            key = "ka-summary"
            css {
                background = Color("#0f172a")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 8.px
                padding = Padding(8.px, 12.px)
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 4.px
            }
            if (currentNamespaces.isEmpty() && currentDataElements.isEmpty()) {
                code {
                    css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#fca5a5") }
                    +"deviceKeyInfo.keyAuthorizations: omitted (empty)"
                }
            } else {
                if (currentNamespaces.isNotEmpty()) {
                    code {
                        css {
                            fontFamily = FontFamily.monospace
                            fontSize = 11.px
                            color = Color("#93c5fd")
                            wordBreak = WordBreak.breakAll
                        }
                        +"nameSpaces: [${currentNamespaces.joinToString(", ")}]"
                    }
                }
                if (currentDataElements.isNotEmpty()) {
                    val deSummary = currentDataElements.entries.joinToString(", ") { (k, v) ->
                        "$k: [${v.joinToString(", ")}]"
                    }
                    code {
                        css {
                            fontFamily = FontFamily.monospace
                            fontSize = 11.px
                            color = Color("#93c5fd")
                            wordBreak = WordBreak.breakAll
                        }
                        +"dataElements: {$deSummary}"
                    }
                }
            }
        }

        p {
            css { margin = 0.px; fontSize = 11.px; color = Color("#94a3b8") }
            +"ISO/IEC 18013-5 \u00a79.1.2.4 forbids listing the same namespace in both nameSpaces and dataElements. Use "
            span { css { fontWeight = FontWeight.bold; color = Color("#e2e8f0") }; +"Clear all" }
            +" to omit keyAuthorizations (for example, while Longfellow ZK resolves longfellow-zk#220)."
        }
    }
}

private fun PropertiesBuilder.keyAuthInputStyle() {
    background = Color("#1e293b")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 7.px
    padding = Padding(6.px, 10.px)
    fontSize = 12.px
    fontFamily = FontFamily.monospace
    boxSizing = BoxSizing.borderBox
}

private fun PropertiesBuilder.keyAuthButtonStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 6.px
    padding = Padding(5.px, 10.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
}

private fun PropertiesBuilder.chipRemoveButtonStyle() {
    background = Color("transparent")
    color = Color("#94a3b8")
    border = web.cssom.None.none
    padding = Padding(0.px, 2.px)
    fontSize = 14.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
}
