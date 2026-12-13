@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.useIsCompactViewport
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.badgeChip
import org.multipaz.tools.frontend.verifier.getAllMultiDocumentCannedRequests
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useMemo
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.Flex
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.GridTemplateColumns
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Margin
import web.cssom.None
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.WordBreak
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.InputType

external interface OpenId4VpSelectRequestStepProps : Props {
    var docTypeRepository: DocumentTypeRepository
    var onSelectSingleDoc: (SingleDocumentCannedRequest, preferSdJwt: Boolean) -> Unit
    var onSelectMultiDoc: (MultiDocumentCannedRequest) -> Unit
    var onImportInput: (rawInput: String) -> Unit
    var onCreateBlank: () -> Unit
}

private enum class OpenId4VpCatalogFilter(val label: String) {
    ALL("All Requests"),
    MDOC("ISO mdoc"),
    MDOC_ZK("ISO mdoc ZKP"),
    SD_JWT("SD-JWT VC"),
    MULTI_DOC("Multi-Document"),
    TRANSACTIONS("Transaction Data"),
}

private data class OpenId4VpSingleDocEntry(
    val key: String,
    val docTypeDisplay: String,
    val canned: SingleDocumentCannedRequest,
    val preferSdJwt: Boolean,
)

val OpenId4VpSelectRequestStep: FC<OpenId4VpSelectRequestStepProps> = FC { props ->
    var searchQuery by useState("")
    var selectedFilter by useState(OpenId4VpCatalogFilter.ALL)
    var selectedDocTypeFilter by useState<String?>(null)
    var showImportBox by useState(false)
    var importText by useState("")
    var importError by useState("")

    val docTypes: List<DocumentType> = props.docTypeRepository.documentTypes

    val singleEntries = useMemo(props.docTypeRepository) {
        buildList {
            docTypes.forEach { dt ->
                dt.cannedRequests.forEach { canned ->
                    if (canned.mdocRequest != null) {
                        add(
                            OpenId4VpSingleDocEntry(
                                key = "single-mdoc-${dt.displayName}-${canned.id}",
                                docTypeDisplay = dt.displayName,
                                canned = canned,
                                preferSdJwt = false,
                            )
                        )
                    }
                    if (canned.jsonRequest != null) {
                        add(
                            OpenId4VpSingleDocEntry(
                                key = "single-sdjwt-${dt.displayName}-${canned.id}",
                                docTypeDisplay = dt.displayName,
                                canned = canned,
                                preferSdJwt = true,
                            )
                        )
                    }
                }
            }
            props.docTypeRepository.extraSingleDocumentCannedRequests.forEach { canned ->
                if (canned.mdocRequest != null) {
                    add(
                        OpenId4VpSingleDocEntry(
                            key = "extra-mdoc-${canned.id}",
                            docTypeDisplay = "Extra Templates",
                            canned = canned,
                            preferSdJwt = false,
                        )
                    )
                }
                if (canned.jsonRequest != null) {
                    add(
                        OpenId4VpSingleDocEntry(
                            key = "extra-sdjwt-${canned.id}",
                            docTypeDisplay = "Extra Templates",
                            canned = canned,
                            preferSdJwt = true,
                        )
                    )
                }
            }
        }
    }

    val multiEntries = useMemo { getAllMultiDocumentCannedRequests() }
    val isPhone = useIsCompactViewport(COMPACT_PHONE_BREAKPOINT_PX)
    val query = searchQuery.trim().lowercase()

    val filteredSingles = singleEntries.filter { entry ->
        if (selectedFilter == OpenId4VpCatalogFilter.MULTI_DOC) return@filter false
        if (selectedDocTypeFilter != null && entry.docTypeDisplay != selectedDocTypeFilter) return@filter false
        val isZk = !entry.preferSdJwt && entry.canned.mdocRequest?.useZkp == true
        val hasTx = entry.canned.transactionData.isNotEmpty()
        val filterOk = when (selectedFilter) {
            OpenId4VpCatalogFilter.ALL -> true
            OpenId4VpCatalogFilter.MDOC -> !entry.preferSdJwt && !isZk
            OpenId4VpCatalogFilter.MDOC_ZK -> isZk
            OpenId4VpCatalogFilter.SD_JWT -> entry.preferSdJwt
            OpenId4VpCatalogFilter.TRANSACTIONS -> hasTx
            OpenId4VpCatalogFilter.MULTI_DOC -> false
        }
        if (!filterOk) return@filter false
        if (query.isEmpty()) return@filter true
        entry.docTypeDisplay.lowercase().contains(query) ||
            entry.canned.displayName.lowercase().contains(query) ||
            (entry.canned.mdocRequest?.docType?.lowercase()?.contains(query) == true) ||
            (entry.canned.jsonRequest?.vct?.lowercase()?.contains(query) == true)
    }

    val filteredMultis = multiEntries.filter { multi ->
        if (selectedDocTypeFilter != null) return@filter false
        val hasTx = !multi.transactionData.isNullOrBlank()
        val filterOk = when (selectedFilter) {
            OpenId4VpCatalogFilter.ALL, OpenId4VpCatalogFilter.MULTI_DOC -> true
            OpenId4VpCatalogFilter.TRANSACTIONS -> hasTx
            OpenId4VpCatalogFilter.MDOC -> multi.dcqlString.contains("mso_mdoc")
            OpenId4VpCatalogFilter.MDOC_ZK -> multi.dcqlString.contains("mso_mdoc_zk")
            OpenId4VpCatalogFilter.SD_JWT -> multi.dcqlString.contains("dc+sd-jwt")
        }
        if (!filterOk) return@filter false
        if (query.isEmpty()) return@filter true
        multi.displayName.lowercase().contains(query) || multi.dcqlString.lowercase().contains(query)
    }

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 16.px
        }

        // Top action strip
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 12.px
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                h3 {
                    css { margin = 0.px; fontSize = 16.px; color = Color(VerifierColors.SLATE_100) }
                    +"Select an OpenID4VP / DCQL Request Template"
                }
                p {
                    css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                    +"Supports ISO mdoc (mso_mdoc), Longfellow ZKP (mso_mdoc_zk), and SD-JWT VC (dc+sd-jwt) via W3C Digital Credentials API and URI Scheme."
                }
            }
            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                button {
                    css {
                        padding = Padding(8.px, 14.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { showImportBox = !showImportBox; importError = "" }
                    +if (showImportBox) "Hide Import" else "Import DCQL / Request JWT"
                }
                button {
                    css {
                        padding = Padding(8.px, 14.px)
                        borderRadius = 8.px
                        border = None.none
                        background = Color(VerifierColors.EMERALD_600)
                        color = Color("#ffffff")
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onCreateBlank() }
                    +"+ Blank DCQL Query"
                }
            }
        }

        if (showImportBox) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                    borderRadius = 12.px
                    padding = 14.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 10.px
                }
                div {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                    +"Paste DCQL JSON, Authorization Request JSON, compact Request Object JWT, or multisigned JWS JSON"
                }
                textarea {
                    value = importText
                    placeholder = """{ "credentials": [ ... ] } or eyJhbGciOi..."""
                    onChange = { importText = it.target.value; importError = "" }
                    css {
                        width = 100.pct
                        minHeight = 110.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 10.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 12.px
                    }
                }
                if (importError.isNotEmpty()) {
                    div {
                        css { fontSize = 12.px; color = Color("#fca5a5") }
                        +importError
                    }
                }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.flexEnd; gap = 8.px }
                    button {
                        css {
                            padding = Padding(7.px, 14.px)
                            borderRadius = 8.px
                            border = None.none
                            background = Color(VerifierColors.BLUE_600)
                            color = Color("#ffffff")
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            try {
                                props.onImportInput(importText)
                            } catch (e: Exception) {
                                importError = e.message ?: e.toString()
                            }
                        }
                        +"Load into Workbench →"
                    }
                }
            }
        }

        // Two-pane layout
        div {
            css {
                display = Display.flex
                gap = 16.px
                flexWrap = FlexWrap.wrap
                alignItems = AlignItems.flexStart
                if (isPhone) {
                    flexDirection = FlexDirection.column
                }
            }

            if (isPhone) {
                // Compact phone filter controls
                div {
                    css {
                        width = 100.pct
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 12.px
                        padding = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 10.px
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Filter templates, docType, VCT..."
                        value = searchQuery
                        onChange = { searchQuery = it.target.value }
                        css {
                            width = 100.pct
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 8.px
                            padding = Padding(8.px, 10.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 12.px
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                        OpenId4VpCatalogFilter.entries.forEach { f ->
                            val active = selectedFilter == f
                            button {
                                key = f.name
                                css {
                                    padding = Padding(6.px, 10.px)
                                    borderRadius = 16.px
                                    border = Border(
                                        1.px,
                                        LineStyle.solid,
                                        Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700),
                                    )
                                    background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_950)
                                    color = Color(if (active) "#ffffff" else VerifierColors.SLATE_300)
                                    fontSize = 11.px
                                    fontWeight = if (active) FontWeight.bold else FontWeight.normal
                                    cursor = Cursor.pointer
                                }
                                onClick = { selectedFilter = f }
                                +f.label
                            }
                        }
                    }
                    select {
                        title = "Filter by Document Type"
                        value = selectedDocTypeFilter ?: ""
                        onChange = { ev ->
                            selectedDocTypeFilter = ev.target.value.takeIf { it.isNotEmpty() }
                        }
                        css {
                            width = 100.pct
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 8.px
                            padding = Padding(8.px, 10.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 13.px
                        }
                        option {
                            value = ""
                            +"All Document Types"
                        }
                        docTypes.forEachIndexed { idx, dt ->
                            option {
                                key = "${dt.displayName}-${dt.mdocDocumentType?.docType ?: dt.jsonDocumentType?.vct ?: idx}"
                                value = dt.displayName
                                +dt.displayName
                            }
                        }
                    }
                }
            } else {
                // Left filter column
                div {
                    css {
                        width = 250.px
                        minWidth = 220.px
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 12.px
                        padding = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 10.px
                        onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                            width = 100.pct
                            minWidth = 0.px
                        }
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Filter templates, docType, VCT..."
                        value = searchQuery
                        onChange = { searchQuery = it.target.value }
                        css {
                            width = 100.pct
                            minWidth = 0.px
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 8.px
                            padding = Padding(8.px, 10.px)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 12.px
                        }
                    }
                    div {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }
                        +"Category"
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        OpenId4VpCatalogFilter.entries.forEach { f ->
                            val active = selectedFilter == f
                            button {
                                key = f.name
                                css {
                                    textAlign = TextAlign.start
                                    padding = Padding(6.px, 10.px)
                                    borderRadius = 8.px
                                    border = None.none
                                    background = Color(if (active) VerifierColors.BLUE_600 else "transparent")
                                    color = Color(if (active) "#ffffff" else VerifierColors.SLATE_300)
                                    fontSize = 12.px
                                    fontWeight = if (active) FontWeight.bold else FontWeight.normal
                                    cursor = Cursor.pointer
                                }
                                onClick = { selectedFilter = f }
                                +f.label
                            }
                        }
                    }
                    div {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400); marginTop = 4.px }
                        +"Document Type"
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        button {
                            css {
                                textAlign = TextAlign.start
                                padding = Padding(5.px, 10.px)
                                borderRadius = 8.px
                                border = None.none
                                background = Color(if (selectedDocTypeFilter == null) VerifierColors.SLATE_700 else "transparent")
                                color = Color(VerifierColors.SLATE_300)
                                fontSize = 12.px
                                cursor = Cursor.pointer
                            }
                            onClick = { selectedDocTypeFilter = null }
                            +"All Document Types"
                        }
                        docTypes.forEachIndexed { idx, dt ->
                            val active = selectedDocTypeFilter == dt.displayName
                            button {
                                key = "${dt.displayName}-${dt.mdocDocumentType?.docType ?: dt.jsonDocumentType?.vct ?: idx}"
                                css {
                                    textAlign = TextAlign.start
                                    padding = Padding(5.px, 10.px)
                                    borderRadius = 8.px
                                    border = None.none
                                    background = Color(if (active) VerifierColors.SLATE_700 else "transparent")
                                    color = Color(VerifierColors.SLATE_300)
                                    fontSize = 12.px
                                    cursor = Cursor.pointer
                                }
                                onClick = { selectedDocTypeFilter = dt.displayName }
                                +dt.displayName
                            }
                        }
                    }
                }
            }

            // Right card grid
            div {
                css {
                    flex = Flex(number(1.0), number(1.0), 320.px)
                    minWidth = 0.px
                    width = 100.pct
                    display = Display.grid
                    gridTemplateColumns = "repeat(auto-fill, minmax(min(100%, 270px), 1fr))".unsafeCast<GridTemplateColumns>()
                    gap = 12.px
                }
                filteredSingles.forEach { entry ->
                    renderSingleDocCard(entry) {
                        props.onSelectSingleDoc(entry.canned, entry.preferSdJwt)
                    }
                }
                filteredMultis.forEach { multi ->
                    renderMultiDocCard(multi) {
                        props.onSelectMultiDoc(multi)
                    }
                }
                if (filteredSingles.isEmpty() && filteredMultis.isEmpty()) {
                    div {
                        css {
                            padding = 24.px
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                            borderRadius = 12.px
                            color = Color(VerifierColors.SLATE_400)
                            fontSize = 13.px
                        }
                        +"No matching templates found."
                    }
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderSingleDocCard(
    entry: OpenId4VpSingleDocEntry,
    onPick: () -> Unit,
) {
    val isSdJwt = entry.preferSdJwt
    val isZk = !isSdJwt && entry.canned.mdocRequest?.useZkp == true
    val typeLabel = if (isSdJwt) {
        entry.canned.jsonRequest?.vct ?: "SD-JWT VC"
    } else {
        entry.canned.mdocRequest?.docType ?: "ISO mdoc"
    }
    div {
        key = entry.key
        css {
            minWidth = 0.px
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 12.px
            padding = 14.px
            display = Display.flex
            flexDirection = FlexDirection.column
            justifyContent = JustifyContent.spaceBetween
            gap = 10.px
        }
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }
                    +entry.docTypeDisplay
                }
                div {
                    css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap }
                    when {
                        isSdJwt -> badgeChip("dc+sd-jwt", "#1e3a8a", "#93c5fd")
                        isZk -> badgeChip("mso_mdoc_zk", "#4c1d95", "#ddd6fe")
                        else -> badgeChip("mso_mdoc", VerifierColors.SLATE_700, VerifierColors.SLATE_100)
                    }
                    if (entry.canned.transactionData.isNotEmpty()) {
                        badgeChip("Tx Data", "#064e3b", VerifierColors.EMERALD_400)
                    }
                }
            }
            h3 {
                css { margin = 0.px; fontSize = 15.px; color = Color(VerifierColors.SLATE_100) }
                +entry.canned.displayName
            }
            span {
                css {
                    fontSize = 11.px
                    fontFamily = FontFamily.monospace
                    color = Color(VerifierColors.SLATE_400)
                    wordBreak = WordBreak.breakAll
                }
                +typeLabel
            }
        }
        button {
            css {
                width = 100.pct
                padding = Padding(8.px, 12.px)
                borderRadius = 8.px
                border = None.none
                background = Color(VerifierColors.BLUE_600)
                color = Color("#ffffff")
                fontSize = 12.px
                fontWeight = FontWeight.bold
                cursor = Cursor.pointer
                hover { background = Color(VerifierColors.BLUE_500) }
            }
            onClick = { onPick() }
            +"Configure OpenID4VP Request →"
        }
    }
}

private fun ChildrenBuilder.renderMultiDocCard(
    multi: MultiDocumentCannedRequest,
    onPick: () -> Unit,
) {
    div {
        key = "multi-${multi.id}"
        css {
            minWidth = 0.px
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 12.px
            padding = 14.px
            display = Display.flex
            flexDirection = FlexDirection.column
            justifyContent = JustifyContent.spaceBetween
            gap = 10.px
        }
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.VIOLET_400); fontWeight = FontWeight.bold }
                    +"Multi-Credential DCQL"
                }
                div {
                    css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap }
                    badgeChip("Multi-Doc", "#4c1d95", "#ddd6fe")
                    if (!multi.transactionData.isNullOrBlank()) {
                        badgeChip("Tx Data", "#064e3b", VerifierColors.EMERALD_400)
                    }
                }
            }
            h3 {
                css { margin = 0.px; fontSize = 15.px; color = Color(VerifierColors.SLATE_100) }
                +multi.displayName
            }
            span {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                +"Includes DCQL credential_sets OR / multi-credential rules."
            }
        }
        button {
            css {
                width = 100.pct
                padding = Padding(8.px, 12.px)
                borderRadius = 8.px
                border = None.none
                background = Color(VerifierColors.BLUE_600)
                color = Color("#ffffff")
                fontSize = 12.px
                fontWeight = FontWeight.bold
                cursor = Cursor.pointer
                hover { background = Color(VerifierColors.BLUE_500) }
            }
            onClick = { onPick() }
            +"Configure Multi-Credential Request →"
        }
    }
}
