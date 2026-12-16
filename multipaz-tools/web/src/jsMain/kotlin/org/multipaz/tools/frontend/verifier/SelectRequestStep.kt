@file:OptIn(
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.io.bytestring.ByteString
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.useIsCompactViewport
import org.multipaz.util.toHex
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.h4
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useState
import web.cssom.AlignItems
import web.cssom.Background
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
import web.cssom.Resize
import web.cssom.TextAlign
import web.cssom.WordBreak
import web.cssom.em
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.file.File
import web.file.FileReader
import web.html.InputType

private const val MAX_REQUEST_FILE_BYTES = 512L * 1024

external interface SelectRequestStepProps : Props {
    var docTypeRepo: DocumentTypeRepository
    var multiDocRequests: List<MultiDocumentCannedRequest>
    var longfellowCircuits: List<ZkSystemSpec>
    var defaultKeyRef: String?
    var onSelectConfig: (DeviceRequestConfig) -> Unit
}

private sealed interface CatalogEntry {
    val searchText: String
    val categoryTags: Set<String>
    val sidebarKey: String

    data class SingleDoc(
        val docType: DocumentType?,
        val sourceLabel: String,
        val canned: SingleDocumentCannedRequest,
    ) : CatalogEntry {
        override val sidebarKey: String = docType?.displayName ?: "Multi-Doc & Extra"
        override val searchText: String = buildString {
            append(sourceLabel).append(' ')
            append(canned.displayName).append(' ')
            append(canned.mdocRequest?.docType ?: "").append(' ')
            append(canned.jsonRequest?.vct ?: "").append(' ')
            canned.mdocRequest?.namespacesToRequest?.forEach { ns ->
                append(ns.namespace).append(' ')
                ns.dataElementsToRequest.keys.forEach { el ->
                    append(el.attribute.identifier).append(' ').append(el.attribute.displayName).append(' ')
                }
            }
            canned.mdocRequest?.portraitEquivalenceRequest?.let { peReq ->
                append(ISO_23220_5_CHV_1_NAMESPACE).append(' ')
                    .append(ISO_23220_5_CHV_1_DATA_ELEMENT).append(' ')
                    .append("portrait equivalence ")
                if (peReq.includePortrait) {
                    canned.mdocRequest?.portraitEquivalenceData?.let { peData ->
                        append(peData.dataElementName).append(' ')
                    }
                }
            }
            canned.jsonRequest?.claimsToRequest?.forEach { c ->
                append(c.identifier).append(' ').append(c.displayName).append(' ')
            }
        }.lowercase()

        override val categoryTags: Set<String> = buildSet {
            val dt = canned.mdocRequest?.docType ?: canned.jsonRequest?.vct ?: ""
            if (dt.contains("18013") || dt.contains("pid", true) || dt.contains("photoid", true) ||
                dt.contains("idpass", true) || dt.contains("aadhaar", true) || dt.contains("residence", true) ||
                dt.contains("naturalization", true) || dt.contains("age", true)
            ) {
                add("identity")
            }
            if (dt.contains("payment", true) || dt.contains("loyalty", true) || dt.contains("boarding", true) ||
                dt.contains("ticket", true) || dt.contains("vehicle", true) || dt.contains("vaccin", true)
            ) {
                add("commercial")
            }
            if (canned.transactionData.isNotEmpty()) add("transactions")
            if (canned.mdocRequest?.useZkp == true) add("zkp")
        }
    }

    data class MultiDoc(
        val canned: MultiDocumentCannedRequest,
    ) : CatalogEntry {
        override val sidebarKey: String = "Multi-Doc & Extra"
        override val searchText: String = "${canned.displayName} ${canned.id} ${canned.dcqlString}".lowercase()
        override val categoryTags: Set<String> = buildSet {
            add("multi")
            if (!canned.transactionData.isNullOrBlank()) add("transactions")
        }
    }
}

val SelectRequestStep: FC<SelectRequestStepProps> = FC { props ->
    var searchQuery by useState("")
    var activeFilter by useState("all") // all, identity, commercial, transactions, zkp, multi
    var activeSidebarType by useState("all")
    var showImportDrawer by useState(false)
    var importText by useState("")
    var importError by useState("")
    val isPhone = useIsCompactViewport(COMPACT_PHONE_BREAKPOINT_PX)

    val entries: List<CatalogEntry> = buildList {
        for (dt in props.docTypeRepo.documentTypes) {
            for (canned in dt.cannedRequests) {
                add(CatalogEntry.SingleDoc(docType = dt, sourceLabel = dt.displayName, canned = canned))
            }
        }
        for (extra in props.docTypeRepo.extraSingleDocumentCannedRequests) {
            add(CatalogEntry.SingleDoc(docType = null, sourceLabel = "Extra Canned Request", canned = extra))
        }
        for (multi in props.multiDocRequests) {
            add(CatalogEntry.MultiDoc(multi))
        }
    }

    val sidebarTypes = buildList {
        add("all" to "All Document Types (${entries.size})")
        for (dt in props.docTypeRepo.documentTypes) {
            if (dt.cannedRequests.isNotEmpty()) {
                add(dt.displayName to "${dt.displayName} (${dt.cannedRequests.size})")
            }
        }
        val extraCount = props.docTypeRepo.extraSingleDocumentCannedRequests.size + props.multiDocRequests.size
        if (extraCount > 0) {
            add("Multi-Doc & Extra" to "Multi-Doc & Extra ($extraCount)")
        }
    }

    val q = searchQuery.trim().lowercase()
    val filteredEntries = entries.filter { entry ->
        val matchesSearch = q.isEmpty() || entry.searchText.contains(q)
        val matchesCategory = activeFilter == "all" || activeFilter in entry.categoryTags
        val matchesSidebar = activeSidebarType == "all" || entry.sidebarKey == activeSidebarType
        matchesSearch && matchesCategory && matchesSidebar
    }

    fun openBlankRequest() {
        val keyRefs = listOfNotNull(props.defaultKeyRef)
        props.onSelectConfig(
            DeviceRequestConfig(
                title = "Custom ISO 18013-5 Request",
                docRequests = emptyList(),
                useCases = emptyList(),
                readerAuthAllKeyRefs = keyRefs,
            )
        )
    }

    fun handleImport() {
        try {
            importError = ""
            val devReq = parseEncodedDeviceRequestInput(importText)
            val cfg = configFromDeviceRequest(
                devReq = devReq,
                titleOverride = null,
                docTypeRepo = props.docTypeRepo,
                defaultKeyRef = props.defaultKeyRef,
            )
            props.onSelectConfig(cfg)
        } catch (e: Throwable) {
            importError = e.message ?: "Failed to parse DeviceRequest"
        }
    }

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 20.px
        }

        // Toolbar: Search, Action Buttons, Category Pills
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
            }

            div {
                css {
                    display = Display.flex
                    flexWrap = FlexWrap.wrap
                    gap = 12.px
                    alignItems = AlignItems.center
                    justifyContent = JustifyContent.spaceBetween
                }

                input {
                    css {
                        flex = Flex(number(1.0), number(1.0), 220.px)
                        minWidth = 0.px
                        maxWidth = 100.pct
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        borderRadius = 8.px
                        color = Color(VerifierColors.SLATE_100)
                        padding = Padding(10.px, 14.px)
                        fontSize = 14.px
                    }
                    placeholder = "Search canned requests, docTypes, or data elements..."
                    value = searchQuery
                    onChange = { searchQuery = it.target.value }
                }

                div {
                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }

                    button {
                        css {
                            padding = Padding(10.px, 16.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SKY_400)
                            fontWeight = FontWeight.bold
                            fontSize = 13.px
                            cursor = Cursor.pointer
                            hover { background = Color(VerifierColors.SLATE_700) }
                        }
                        onClick = { showImportDrawer = !showImportDrawer }
                        +if (showImportDrawer) "✕ Close Import" else "📥 Import DeviceRequest"
                    }

                    button {
                        css {
                            padding = Padding(10.px, 16.px)
                            borderRadius = 8.px
                            border = None.none
                            background = Color(VerifierColors.BLUE_600)
                            color = Color("#ffffff")
                            fontWeight = FontWeight.bold
                            fontSize = 13.px
                            cursor = Cursor.pointer
                            hover { background = Color(VerifierColors.BLUE_500) }
                        }
                        onClick = { openBlankRequest() }
                        +"+ Blank Custom Request"
                    }
                }
            }

            // Category Filter Pills
            div {
                css {
                    display = Display.flex
                    gap = 8.px
                    flexWrap = FlexWrap.wrap
                }
                val categories = listOf(
                    "all" to "All Templates",
                    "identity" to "Identity & Age",
                    "commercial" to "Payments, Vehicles & Passes",
                    "transactions" to "Transaction Data",
                    "zkp" to "Zero-Knowledge Proofs",
                    "multi" to "Multi-Document Sets",
                )
                for ((catId, label) in categories) {
                    val active = activeFilter == catId
                    button {
                        css {
                            padding = Padding(6.px, 12.px)
                            borderRadius = 20.px
                            border = Border(
                                1.px,
                                LineStyle.solid,
                                Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700),
                            )
                            background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                            color = Color(if (active) "#ffffff" else VerifierColors.SLATE_300)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { activeFilter = catId }
                        +label
                    }
                }
            }
        }

        // Collapsible Import Encoded DeviceRequest Drawer
        if (showImportDrawer) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                    borderRadius = 12.px
                    padding = 20.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 12.px
                }

                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                    h4 {
                        css { margin = 0.px; color = Color(VerifierColors.SKY_400); fontSize = 15.px }
                        +"Import Encoded ISO 18013-5 DeviceRequest"
                    }
                    label {
                        css {
                            padding = Padding(6.px, 12.px)
                            borderRadius = 6.px
                            background = Color(VerifierColors.SLATE_700)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 12.px
                            cursor = Cursor.pointer
                        }
                        +"📁 Upload CBOR File"
                        input {
                            type = "file".unsafeCast<InputType>()
                            css { display = None.none }
                            onChange = { ev ->
                                val files = ev.target.asDynamic().files
                                if (files != null && files.length > 0) {
                                    val file = files[0].unsafeCast<File>()
                                    if (file.size.toDouble() > MAX_REQUEST_FILE_BYTES) {
                                        importError = "Uploaded request file exceeds maximum allowed size (512 KiB)"
                                    } else {
                                        val reader = FileReader()
                                        reader.asDynamic().onload = {
                                            val buf = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                                            val bytes = Int8Array(buf).toByteArray()
                                            val txt = bytes.decodeToString()
                                            importText = if (txt.trimStart().startsWith("{") ||
                                                txt.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it.isWhitespace() }
                                            ) {
                                                txt.trim()
                                            } else {
                                                ByteString(bytes).toHex()
                                            }
                                            importError = ""
                                        }
                                        reader.asDynamic().onerror = {
                                            importError = "Failed to read selected request file"
                                        }
                                        reader.readAsArrayBuffer(file)
                                    }
                                }
                                ev.target.asDynamic().value = ""
                            }
                        }
                    }
                }

                textarea {
                    css {
                        width = 100.pct
                        height = 100.px
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        borderRadius = 8.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 12.px
                        padding = 10.px
                        resize = "vertical".unsafeCast<Resize>()
                    }
                    placeholder = "Paste CBOR DeviceRequest (Hex / Base64 / Base64Url) or W3C DC API request JSON..."
                    value = importText
                    onChange = { importText = it.target.value }
                }

                if (importError.isNotEmpty()) {
                    div {
                        css { color = Color(VerifierColors.RED_400); fontSize = 13.px; fontWeight = FontWeight.bold }
                        +importError
                    }
                }

                div {
                    css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                    button {
                        css {
                            padding = Padding(8.px, 18.px)
                            borderRadius = 8.px
                            border = None.none
                            background = Color(VerifierColors.BLUE_600)
                            color = Color("#ffffff")
                            fontWeight = FontWeight.bold
                            fontSize = 13.px
                            cursor = Cursor.pointer
                        }
                        disabled = importText.isBlank()
                        onClick = { handleImport() }
                        +"Load into Request Workbench →"
                    }
                }
            }
        }

        // Two-pane Catalog Browser: Document Types Sidebar + Cards Grid
        div {
            css {
                display = Display.grid
                gridTemplateColumns = "minmax(220px, 260px) 1fr".unsafeCast<GridTemplateColumns>()
                gap = 20.px
                alignItems = AlignItems.start
                onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                    gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                    gap = 12.px
                }
            }

            // Left Document Types Sidebar (compact select dropdown on phone screens)
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 12.px
                    padding = 12.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = if (isPhone) 6.px else 4.px
                    minWidth = 0.px
                }
                div {
                    css {
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        color = Color(VerifierColors.SLATE_400)
                        padding = if (isPhone) Padding(0.px, 2.px) else Padding(4.px, 8.px, 8.px, 8.px)
                    }
                    +"DOCUMENT TYPES"
                }
                if (isPhone) {
                    select {
                        title = "Filter by Document Type"
                        value = activeSidebarType
                        onChange = { ev -> activeSidebarType = ev.target.value }
                        css {
                            width = 100.pct
                            maxWidth = 100.pct
                            background = Color(VerifierColors.SLATE_800)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            borderRadius = 8.px
                            color = Color(VerifierColors.SLATE_100)
                            padding = Padding(8.px, 10.px)
                            fontSize = 13.px
                        }
                        for ((sidebarIdx, pair) in sidebarTypes.withIndex()) {
                            val (keyId, label) = pair
                            option {
                                key = "doc-opt-$sidebarIdx-$keyId"
                                value = keyId
                                +label
                            }
                        }
                    }
                } else {
                    for ((keyId, label) in sidebarTypes) {
                        val selected = activeSidebarType == keyId
                        button {
                            css {
                                textAlign = TextAlign.left
                                padding = Padding(8.px, 10.px)
                                borderRadius = 8.px
                                border = None.none
                                background = Color(if (selected) VerifierColors.BLUE_600 else "transparent")
                                color = Color(if (selected) "#ffffff" else VerifierColors.SLATE_300)
                                fontSize = 13.px
                                fontWeight = if (selected) FontWeight.bold else FontWeight.normal
                                cursor = Cursor.pointer
                                hover {
                                    if (!selected) background = Color(VerifierColors.SLATE_800)
                                }
                            }
                            onClick = { activeSidebarType = keyId }
                            +label
                        }
                    }
                }
            }

            // Right Request Cards Grid
            div {
                css {
                    minWidth = 0.px
                }
                if (filteredEntries.isEmpty()) {
                    div {
                        css {
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 12.px
                            padding = 32.px
                            textAlign = TextAlign.center
                            color = Color(VerifierColors.SLATE_400)
                        }
                        p {
                            css { marginTop = 0.px; fontSize = 15.px }
                            +"No canned requests matched your filter."
                        }
                        button {
                            css {
                                padding = Padding(8.px, 16.px)
                                borderRadius = 8.px
                                border = None.none
                                background = Color(VerifierColors.SLATE_700)
                                color = Color(VerifierColors.SLATE_100)
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                searchQuery = ""
                                activeFilter = "all"
                                activeSidebarType = "all"
                            }
                            +"Reset Filters"
                        }
                    }
                } else {
                    div {
                        css {
                            display = Display.grid
                            gridTemplateColumns = "repeat(auto-fill, minmax(min(100%, 280px), 1fr))".unsafeCast<GridTemplateColumns>()
                            gap = 16.px
                        }
                        for (entry in filteredEntries) {
                            when (entry) {
                                is CatalogEntry.SingleDoc -> renderSingleDocCard(
                                    entry = entry,
                                    onPick = { fmt ->
                                        val title = "${entry.sourceLabel} — ${entry.canned.displayName}"
                                        props.onSelectConfig(
                                            configFromSingleCannedRequest(
                                                title = title,
                                                canned = entry.canned,
                                                format = fmt,
                                                defaultKeyRef = props.defaultKeyRef,
                                                docTypeRepo = props.docTypeRepo,
                                                zkSystemSpecs = props.longfellowCircuits,
                                            )
                                        )
                                    }
                                )
                                is CatalogEntry.MultiDoc -> renderMultiDocCard(
                                    entry = entry,
                                    onPick = {
                                        props.onSelectConfig(
                                            configFromMultiCannedRequest(
                                                canned = entry.canned,
                                                docTypeRepo = props.docTypeRepo,
                                                defaultKeyRef = props.defaultKeyRef,
                                            )
                                        )
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderSingleDocCard(
    entry: CatalogEntry.SingleDoc,
    onPick: (format: String) -> Unit,
) {
    val hasMdoc = entry.canned.mdocRequest != null
    val hasVc = entry.canned.jsonRequest != null
    val baseMdocElems = entry.canned.mdocRequest?.namespacesToRequest
        ?.flatMap { ns -> ns.dataElementsToRequest.keys.map { it.attribute.displayName } }
        ?: emptyList()
    val peReq = entry.canned.mdocRequest?.portraitEquivalenceRequest
    val peData = entry.canned.mdocRequest?.portraitEquivalenceData
    val mdocElems = if (peReq != null) {
        val chvLabel = if (peReq.includePortrait && peData != null) {
            "$ISO_23220_5_CHV_1_DATA_ELEMENT (or ${peData.dataElementName})"
        } else {
            ISO_23220_5_CHV_1_DATA_ELEMENT
        }
        baseMdocElems + chvLabel
    } else {
        baseMdocElems
    }
    val vcClaims = entry.canned.jsonRequest?.claimsToRequest?.map { it.displayName } ?: emptyList()
    val previewNames = (if (mdocElems.isNotEmpty()) mdocElems else vcClaims)

    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 12.px
            padding = 18.px
            display = Display.flex
            flexDirection = FlexDirection.column
            justifyContent = JustifyContent.spaceBetween
            gap = 12.px
        }

        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }
                    +entry.sourceLabel
                }
                div {
                    css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap }
                    if (hasMdoc) {
                        badgeChip("mso_mdoc", VerifierColors.SLATE_700, VerifierColors.SLATE_100)
                    }
                    if (hasVc) {
                        badgeChip("dc+sd-jwt", "#1e3a8a", "#93c5fd")
                    }
                    if (entry.canned.mdocRequest?.portraitEquivalenceRequest != null) {
                        badgeChip("Portrait Eq.", "#0c4a6e", VerifierColors.SKY_400)
                    }
                    if (entry.canned.mdocRequest?.useZkp == true) {
                        badgeChip("ZKP", "#4c1d95", "#ddd6fe")
                    }
                    if (entry.canned.transactionData.isNotEmpty()) {
                        badgeChip("Tx Data", "#064e3b", VerifierColors.EMERALD_400)
                    }
                }
            }

            h3 {
                css { margin = Margin(2.px, 0.px, 0.px, 0.px); fontSize = 16.px; color = Color(VerifierColors.SLATE_100) }
                +entry.canned.displayName
            }

            div {
                css {
                    fontSize = 11.px
                    fontFamily = FontFamily.monospace
                    color = Color(VerifierColors.SLATE_400)
                    wordBreak = WordBreak.breakAll
                }
                +(entry.canned.mdocRequest?.docType ?: entry.canned.jsonRequest?.vct ?: "")
            }

            div {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); lineHeight = 1.4.em }
                val summary = previewNames.take(5).joinToString(", ")
                val extra = previewNames.size - 5
                +if (extra > 0) "$summary, +$extra more" else summary.ifEmpty { "No attributes listed" }
            }
        }

        div {
            css { display = Display.flex; gap = 8.px; marginTop = 4.px; flexWrap = FlexWrap.wrap }
            if (hasMdoc && hasVc) {
                button {
                    css {
                        flexGrow = number(1.0)
                        padding = Padding(8.px, 10.px)
                        borderRadius = 8.px
                        border = None.none
                        background = Color(VerifierColors.BLUE_600)
                        color = Color("#ffffff")
                        fontWeight = FontWeight.bold
                        fontSize = 12.px
                        cursor = Cursor.pointer
                        hover { background = Color(VerifierColors.BLUE_500) }
                    }
                    onClick = { onPick("mdoc") }
                    +"Open mdoc →"
                }
                button {
                    css {
                        flexGrow = number(1.0)
                        padding = Padding(8.px, 10.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontWeight = FontWeight.bold
                        fontSize = 12.px
                        cursor = Cursor.pointer
                        hover { background = Color(VerifierColors.SLATE_700) }
                    }
                    onClick = { onPick("vc") }
                    +"Open SD-JWT →"
                }
            } else {
                button {
                    css {
                        width = 100.pct
                        padding = Padding(8.px, 12.px)
                        borderRadius = 8.px
                        border = None.none
                        background = Color(VerifierColors.BLUE_600)
                        color = Color("#ffffff")
                        fontWeight = FontWeight.bold
                        fontSize = 12.px
                        cursor = Cursor.pointer
                        hover { background = Color(VerifierColors.BLUE_500) }
                    }
                    onClick = { onPick(if (hasMdoc) "mdoc" else "vc") }
                    +"Configure Request →"
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderMultiDocCard(
    entry: CatalogEntry.MultiDoc,
    onPick: () -> Unit,
) {
    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 12.px
            padding = 18.px
            display = Display.flex
            flexDirection = FlexDirection.column
            justifyContent = JustifyContent.spaceBetween
            gap = 12.px
        }
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 6.px }
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.VIOLET_400); fontWeight = FontWeight.bold }
                    +"Multi-Document Bundle"
                }
                div {
                    css { display = Display.flex; gap = 4.px }
                    badgeChip("Multi-Doc", "#4c1d95", "#ddd6fe")
                    if (!entry.canned.transactionData.isNullOrBlank()) {
                        badgeChip("Tx Data", "#064e3b", VerifierColors.EMERALD_400)
                    }
                }
            }
            h3 {
                css { margin = Margin(2.px, 0.px, 0.px, 0.px); fontSize = 16.px; color = Color(VerifierColors.SLATE_100) }
                +entry.canned.displayName
            }
            div {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                +"Converts DCQL multi-credential set into ISO 18013-5 UseCases & DocRequests."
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
                fontWeight = FontWeight.bold
                fontSize = 12.px
                cursor = Cursor.pointer
                hover { background = Color(VerifierColors.BLUE_500) }
            }
            onClick = { onPick() }
            +"Configure Multi-Doc Request →"
        }
    }
}
