@file:OptIn(
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.coroutines.launch
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.tools.frontend.mainScope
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
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.file.File
import web.file.FileReader
import web.html.InputType

private const val MAX_CERT_FILE_BYTES = 2L * 1024 * 1024

external interface RequestWorkbenchStepProps : Props {
    var config: DeviceRequestConfig
    var docTypeRepo: DocumentTypeRepository
    var longfellowCircuits: List<ZkSystemSpec>
    var poolStatuses: List<BuiltInPoolStatus>
    var importedKeys: List<ImportedReaderKey>
    var ephemeralKeys: List<EphemeralReaderKey>
    var onChangeConfig: (DeviceRequestConfig) -> Unit
    var onBackToSelect: () -> Unit
    var onOpenKeysModal: () -> Unit
}

val RequestWorkbenchStep: FC<RequestWorkbenchStepProps> = FC { props ->
    val config = props.config
    var newNamespaceInputs by useState<Map<String, String>>(emptyMap())
    var newElementInputs by useState<Map<String, String>>(emptyMap())
    var expandedAdvancedTab by useState<Map<String, String>>(emptyMap()) // docId -> "" | "encryption" | "tx" | "zkp" | "constraints"
    var showUseCasesPanel by useState(false)
    var akiCertPaste by useState<Map<String, String>>(emptyMap())
    var akiError by useState<Map<String, String>>(emptyMap())

    // Payment / Ping quick builder fields keyed by docId
    var payAmounts by useState<Map<String, String>>(emptyMap())
    var payCurrencies by useState<Map<String, String>>(emptyMap())
    var payPayees by useState<Map<String, String>>(emptyMap())
    var payTips by useState<Map<String, Boolean>>(emptyMap())
    var pingTexts by useState<Map<String, String>>(emptyMap())
    var pingBlobs by useState<Map<String, String>>(emptyMap())
    var customTxId by useState<Map<String, String>>(emptyMap())
    var customTxCdn by useState<Map<String, String>>(emptyMap())
    var customTxError by useState<Map<String, String>>(emptyMap())
    var txEditorErrors by useState<Map<String, String>>(emptyMap())

    val allAvailableKeys: List<Triple<String, String, Boolean>> = buildList {
        for (pool in props.poolStatuses) {
            val statusSuffix = when {
                !pool.browserSupported -> " (Browser PQ unsupported)"
                pool.cachedKeyCount > 0 -> " (${pool.cachedKeyCount} cached)"
                else -> " (Replenishes on use)"
            }
            add(Triple(KeyRefs.builtinRefFor(pool.profileId), "Built-in: ${pool.displayName}$statusSuffix", pool.browserSupported))
        }
        for (imp in props.importedKeys) {
            add(Triple(KeyRefs.imported(imp.id), "Imported: ${imp.label} (${imp.algorithmLabel})", true))
        }
        for (eph in props.ephemeralKeys) {
            add(Triple(KeyRefs.auto(eph.id), "Auto: ${eph.label} (${eph.algorithm.name})", true))
        }
    }

    fun updateDoc(idx: Int, transform: (DocRequestConfig) -> DocRequestConfig) {
        val next = config.docRequests.mapIndexed { i, d -> if (i == idx) transform(d) else d }
        props.onChangeConfig(config.copy(docRequests = next))
    }

    fun syncTransactionNamespace(
        namespaces: List<NamespaceConfig>,
        txList: List<TransactionDataEntryConfig>,
    ): List<NamespaceConfig> {
        val cleaned = namespaces.filter { it.name != ISO_18013_TRANSACTION_DATA_NAMESPACE }
        if (txList.isEmpty()) return cleaned
        val txElements = txList.map { DataElementConfig(it.typeIdentifier, false) }.distinctBy { it.name }
        return cleaned + NamespaceConfig(ISO_18013_TRANSACTION_DATA_NAMESPACE, txElements)
    }

    fun toggleReaderAuthAllKey(ref: String) {
        val next = if (ref in config.readerAuthAllKeyRefs) {
            config.readerAuthAllKeyRefs - ref
        } else {
            config.readerAuthAllKeyRefs + ref
        }
        props.onChangeConfig(config.copy(readerAuthAllKeyRefs = next))
    }

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 16.px
        }

        // Top Bar: Back + Title + Version + Add DocRequest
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
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                button {
                    css {
                        padding = Padding(7.px, 14.px)
                        borderRadius = 8.px
                        border = None.none
                        background = Color(VerifierColors.SLATE_700)
                        color = Color(VerifierColors.SLATE_100)
                        fontWeight = FontWeight.bold
                        fontSize = 13.px
                        cursor = Cursor.pointer
                        hover { background = Color(VerifierColors.SLATE_600) }
                    }
                    onClick = { props.onBackToSelect() }
                    +"← Back to Templates"
                }

                div {
                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    span {
                        css {
                            fontSize = 12.px
                            color = Color(VerifierColors.SLATE_400)
                            fontWeight = FontWeight.bold
                        }
                        +"DeviceRequest Version"
                    }
                    select {
                        css {
                            background = Color(VerifierColors.SLATE_800)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            borderRadius = 6.px
                            color = Color(VerifierColors.SLATE_100)
                            padding = Padding(6.px, 10.px)
                            fontSize = 12.px
                        }
                        value = if (config.versionMode == "1.0") "1.0" else "1.1"
                        onChange = { ev -> props.onChangeConfig(config.copy(versionMode = ev.target.value)) }
                        option { value = "1.1"; +"1.1 (ISO/IEC 18013-5 Second Edition)" }
                        option { value = "1.0"; +"1.0 (ISO/IEC 18013-5:2021)" }
                    }

                    button {
                        css {
                            padding = Padding(7.px, 14.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SKY_400)
                            fontWeight = FontWeight.bold
                            fontSize = 12.px
                            cursor = Cursor.pointer
                            hover { background = Color(VerifierColors.SLATE_700) }
                        }
                        onClick = {
                            val firstDt = props.docTypeRepo.documentTypes.firstOrNull()?.mdocDocumentType?.docType
                                ?: "org.iso.18013.5.1.mDL"
                            val firstNs = props.docTypeRepo.getDocumentTypeForMdoc(firstDt)
                                ?.mdocDocumentType?.namespaces?.keys?.firstOrNull() ?: "org.iso.18013.5.1"
                            val firstElem = props.docTypeRepo.getDocumentTypeForMdoc(firstDt)
                                ?.mdocDocumentType?.namespaces?.get(firstNs)?.dataElements?.keys?.firstOrNull()
                                ?: "given_name"
                            val newDoc = DocRequestConfig(
                                docType = firstDt,
                                namespaces = listOf(NamespaceConfig(firstNs, listOf(DataElementConfig(firstElem, false)))),
                            )
                            val updatedDocs = config.docRequests + newDoc
                            val updatedUseCases = if (config.useCases.isEmpty()) {
                                listOf(UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(updatedDocs.indices.toList()))))
                            } else {
                                config.useCases
                            }
                            props.onChangeConfig(config.copy(docRequests = updatedDocs, useCases = updatedUseCases))
                        }
                        +"+ Add DocRequest"
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center }
                span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"Request Name:" }
                input {
                    css {
                        flexGrow = number(1.0)
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        borderRadius = 6.px
                        color = Color(VerifierColors.SLATE_100)
                        padding = Padding(6.px, 10.px)
                        fontSize = 13.px
                    }
                    value = config.title
                    onChange = { ev -> props.onChangeConfig(config.copy(title = ev.target.value)) }
                }
            }
        }

        // Global Reader Authentication Panel
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                h4 { css { margin = 0.px; fontSize = 14.px; color = Color(VerifierColors.SKY_400) }; +"🔑 Reader Authentication — readerAuthAll (v1.1 Multi-Sig)" }
                div {
                    css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                    if (config.readerAuthAllKeyRefs.isNotEmpty()) {
                        button {
                            css {
                                padding = Padding(5.px, 10.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SLATE_300)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { props.onChangeConfig(config.copy(readerAuthAllKeyRefs = emptyList())) }
                            +"Clear"
                        }
                    }
                    button {
                        css {
                            padding = Padding(5.px, 10.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.EMERALD_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { props.onOpenKeysModal() }
                        +"Manage Reader Keys ⚙"
                    }
                }
            }

            div {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                +"Select zero or more keys for `readerAuthAll` signatures (v1.1). You can also add per-DocRequest `readerAuth` independently inside each document card below (both may be used together)."
            }
            div {
                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 8.px }
                for ((ref, labelText, supported) in allAvailableKeys) {
                    val selected = ref in config.readerAuthAllKeyRefs
                    button {
                        css {
                            padding = Padding(6.px, 10.px)
                            borderRadius = 8.px
                            border = Border(
                                1.px,
                                LineStyle.solid,
                                Color(if (selected) VerifierColors.EMERALD_400 else VerifierColors.SLATE_700),
                            )
                            background = Color(if (selected) "#064e3b" else VerifierColors.SLATE_800)
                            color = Color(
                                when {
                                    !supported -> VerifierColors.AMBER_400
                                    selected -> VerifierColors.EMERALD_400
                                    else -> VerifierColors.SLATE_300
                                }
                            )
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { toggleReaderAuthAllKey(ref) }
                        +if (selected) "✓ $labelText" else labelText
                    }
                }
            }
        }

        // Document Request Cards
        config.docRequests.forEachIndexed { docIdx, docReq ->
            val knownDocType = props.docTypeRepo.getDocumentTypeForMdoc(docReq.docType)
                ?: props.docTypeRepo.getDocumentTypeForJson(docReq.docType)
            val activeAdvTab = expandedAdvancedTab[docReq.id] ?: ""

            div {
                key = docReq.id
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 12.px
                    padding = 18.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 14.px
                }

                // DocRequest Header Row
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px }
                        span {
                            css {
                                background = Color(VerifierColors.BLUE_600)
                                color = Color("#ffffff")
                                borderRadius = 6.px
                                padding = Padding(3.px, 8.px)
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                            }
                            +"DocRequest #$docIdx"
                        }
                        if (docReq.readerAuthKeyRef != null) {
                            span {
                                css { background = Color("#0c4a6e"); color = Color(VerifierColors.SKY_400); padding = Padding(3.px, 8.px); borderRadius = 6.px; fontSize = 11.px; fontWeight = FontWeight.bold }
                                +"🔑 Doc ReaderAuth"
                            }
                        }
                        if (docReq.encryption.enabled) {
                            span {
                                css { background = Color("#78350f"); color = Color(VerifierColors.AMBER_400); padding = Padding(3.px, 8.px); borderRadius = 6.px; fontSize = 11.px; fontWeight = FontWeight.bold }
                                +"🔒 Encrypted"
                            }
                        }
                        if (docReq.transactionData.isNotEmpty()) {
                            span {
                                css { background = Color("#064e3b"); color = Color(VerifierColors.EMERALD_400); padding = Padding(3.px, 8.px); borderRadius = 6.px; fontSize = 11.px; fontWeight = FontWeight.bold }
                                +"Tx (${docReq.transactionData.size})"
                            }
                        }
                        if (docReq.zkEnabled) {
                            span {
                                css { background = Color("#4c1d95"); color = Color("#ddd6fe"); padding = Padding(3.px, 8.px); borderRadius = 6.px; fontSize = 11.px; fontWeight = FontWeight.bold }
                                +"ZKP"
                            }
                        }
                    }

                    if (config.docRequests.size > 1) {
                        button {
                            css {
                                padding = Padding(4.px, 10.px)
                                borderRadius = 6.px
                                border = None.none
                                background = Color("#7f1d1d")
                                color = Color("#fca5a5")
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val nextDocs = config.docRequests.filterIndexed { i, _ -> i != docIdx }
                                props.onChangeConfig(config.copy(docRequests = nextDocs))
                            }
                            +"Remove DocRequest"
                        }
                    }
                }

                // DocType & DocFormat Row
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "2fr 1fr".unsafeCast<GridTemplateColumns>()
                        gap = 10.px
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"DocType / VCT" }
                        input {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 13.px
                                padding = Padding(7.px, 10.px)
                            }
                            value = docReq.docType
                            onChange = { ev -> updateDoc(docIdx) { it.copy(docType = ev.target.value) } }
                        }
                    }

                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"docFormat (Optional)" }
                        select {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 13.px
                                padding = Padding(7.px, 10.px)
                            }
                            value = docReq.docFormat
                            onChange = { ev -> updateDoc(docIdx) { it.copy(docFormat = ev.target.value) } }
                            option { value = ""; +"Default (mso_mdoc)" }
                            option { value = "mso_mdoc"; +"mso_mdoc" }
                            option { value = "dc+sd-jwt"; +"dc+sd-jwt" }
                            option { value = "mso_mdoc_zk"; +"mso_mdoc_zk" }
                        }
                    }
                }

                // Known DocType Quick Switcher
                div {
                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"Load schema:" }
                    select {
                        css {
                            background = Color(VerifierColors.SLATE_800)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px
                            color = Color(VerifierColors.SLATE_300)
                            fontSize = 12.px
                            padding = Padding(4.px, 8.px)
                        }
                        value = ""
                        onChange = { ev ->
                            val selectedId = ev.target.value
                            val dt = props.docTypeRepo.documentTypes.find {
                                it.mdocDocumentType?.docType == selectedId || it.jsonDocumentType?.vct == selectedId
                            }
                            if (dt?.mdocDocumentType != null) {
                                val mdocDt = dt.mdocDocumentType!!
                                val firstNs = mdocDt.namespaces.values.firstOrNull()
                                val sampleElems = firstNs?.dataElements?.keys?.take(3)?.map { DataElementConfig(it, false) }
                                    ?: emptyList()
                                updateDoc(docIdx) {
                                    it.copy(
                                        docType = mdocDt.docType,
                                        namespaces = if (firstNs != null) listOf(NamespaceConfig(firstNs.namespace, sampleElems)) else it.namespaces,
                                    )
                                }
                            } else if (dt?.jsonDocumentType != null) {
                                updateDoc(docIdx) {
                                    it.copy(docType = dt.jsonDocumentType!!.vct, docFormat = "dc+sd-jwt")
                                }
                            }
                        }
                        option { value = ""; +"Pick a known DocumentType..." }
                        for (dt in props.docTypeRepo.documentTypes) {
                            dt.mdocDocumentType?.let { m ->
                                option { value = m.docType; +"${dt.displayName} (mdoc: ${m.docType})" }
                            }
                            dt.jsonDocumentType?.let { j ->
                                option { value = j.vct; +"${dt.displayName} (vct: ${j.vct})" }
                            }
                        }
                    }
                }

                // Per-DocRequest ReaderAuth Selector (optional; independent of ReaderAuthAll)
                div {
                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    label { css { fontSize = 12.px; color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }; +"Per-DocRequest readerAuth (Optional):" }
                    select {
                        css {
                            flexGrow = number(1.0)
                            background = Color(VerifierColors.SLATE_800)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            borderRadius = 6.px
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 12.px
                            padding = Padding(6.px, 10.px)
                        }
                        value = docReq.readerAuthKeyRef ?: ""
                        onChange = { ev ->
                            val chosen = ev.target.value.takeIf { it.isNotEmpty() }
                            updateDoc(docIdx) { it.copy(readerAuthKeyRef = chosen) }
                        }
                        option { value = ""; +"None (No per-doc readerAuth)" }
                        for ((ref, labelText, _) in allAvailableKeys) {
                            option { value = ref; +labelText }
                        }
                    }
                }

                // Namespaces & Requested Data Elements
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                    h4 { css { margin = 0.px; fontSize = 13.px; color = Color(VerifierColors.SLATE_300) }; +"Requested Namespaces & Data Elements" }

                    docReq.namespaces.forEachIndexed { nsIdx, ns ->
                        val nsKey = "${docReq.id}-$nsIdx"
                        val knownNsElems = when (ns.name) {
                            ISO_23220_5_CHV_1_NAMESPACE -> listOf(ISO_23220_5_CHV_1_DATA_ELEMENT)
                            else -> knownDocType?.mdocDocumentType?.namespaces?.get(ns.name)?.dataElements?.keys?.toList()
                                ?: emptyList()
                        }
                        val remainingSuggestions = knownNsElems.filter { cand -> ns.elements.none { it.name == cand } }

                        div {
                            key = "$nsKey-${ns.name}"
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 8.px
                                padding = 12.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 8.px
                            }

                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 8.px }
                                input {
                                    css {
                                        flexGrow = number(1.0)
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        color = Color(VerifierColors.SKY_400)
                                        fontFamily = FontFamily.monospace
                                        fontWeight = FontWeight.bold
                                        fontSize = 12.px
                                        padding = Padding(5.px, 8.px)
                                    }
                                    value = ns.name
                                    onChange = { ev ->
                                        val nextNsName = ev.target.value
                                        updateDoc(docIdx) { d ->
                                            d.copy(namespaces = d.namespaces.mapIndexed { i, n -> if (i == nsIdx) n.copy(name = nextNsName) else n })
                                        }
                                    }
                                }
                                if (docReq.namespaces.size > 1) {
                                    button {
                                        css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer; fontSize = 12.px }
                                        onClick = {
                                            updateDoc(docIdx) { d -> d.copy(namespaces = d.namespaces.filterIndexed { i, _ -> i != nsIdx }) }
                                        }
                                        +"✕ Remove NS"
                                    }
                                }
                            }

                            // Elements Chips
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                ns.elements.forEachIndexed { elIdx, elem ->
                                    div {
                                        key = "${elem.name}-$elIdx"
                                        css {
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            borderRadius = 6.px
                                            padding = Padding(4.px, 8.px)
                                            display = Display.flex
                                            alignItems = AlignItems.center
                                            gap = 6.px
                                            fontSize = 12.px
                                        }
                                        span { css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100) }; +elem.name }
                                        button {
                                            css {
                                                padding = Padding(2.px, 6.px)
                                                borderRadius = 4.px
                                                border = None.none
                                                background = Color(if (elem.intentToRetain) "#7c3aed" else VerifierColors.SLATE_700)
                                                color = Color(if (elem.intentToRetain) "#ffffff" else VerifierColors.SLATE_400)
                                                fontSize = 10.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            title = "Toggle intentToRetain"
                                            onClick = {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        namespaces = d.namespaces.mapIndexed { i, n ->
                                                            if (i == nsIdx) {
                                                                n.copy(elements = n.elements.mapIndexed { j, e ->
                                                                    if (j == elIdx) e.copy(intentToRetain = !e.intentToRetain) else e
                                                                })
                                                            } else {
                                                                n
                                                            }
                                                        }
                                                    )
                                                }
                                            }
                                            +if (elem.intentToRetain) "Retain: Y" else "Retain: N"
                                        }
                                        button {
                                            css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer; fontWeight = FontWeight.bold }
                                            onClick = {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        namespaces = d.namespaces.mapIndexed { i, n ->
                                                            if (i == nsIdx) n.copy(elements = n.elements.filterIndexed { j, _ -> j != elIdx }) else n
                                                        }
                                                    )
                                                }
                                            }
                                            +"×"
                                        }
                                    }
                                }
                            }

                            // Add Element Row + Known Elements Picker
                            div {
                                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                                if (remainingSuggestions.isNotEmpty()) {
                                    select {
                                        css {
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            borderRadius = 6.px
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 12.px
                                            padding = Padding(4.px, 8.px)
                                        }
                                        value = ""
                                        onChange = { ev ->
                                            val chosen = ev.target.value
                                            if (chosen.isNotBlank()) {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        namespaces = d.namespaces.mapIndexed { i, n ->
                                                            if (i == nsIdx) n.copy(elements = n.elements + DataElementConfig(chosen, false)) else n
                                                        }
                                                    )
                                                }
                                            }
                                        }
                                        option { value = ""; +"+ Pick known attribute..." }
                                        for (cand in remainingSuggestions) {
                                            option { value = cand; +cand }
                                        }
                                    }
                                }
                                input {
                                    css {
                                        flexGrow = number(1.0)
                                        minWidth = 140.px
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                        padding = Padding(4.px, 8.px)
                                    }
                                    placeholder = "Custom elementIdentifier..."
                                    value = newElementInputs[nsKey] ?: ""
                                    onChange = { ev -> newElementInputs = newElementInputs + (nsKey to ev.target.value) }
                                }
                                button {
                                    css {
                                        padding = Padding(5.px, 10.px)
                                        borderRadius = 6.px
                                        border = None.none
                                        background = Color(VerifierColors.BLUE_600)
                                        color = Color("#ffffff")
                                        fontSize = 11.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        val name = (newElementInputs[nsKey] ?: "").trim()
                                        if (name.isNotEmpty() && ns.elements.none { it.name == name }) {
                                            updateDoc(docIdx) { d ->
                                                d.copy(
                                                    namespaces = d.namespaces.mapIndexed { i, n ->
                                                        if (i == nsIdx) n.copy(elements = n.elements + DataElementConfig(name, false)) else n
                                                    }
                                                )
                                            }
                                            newElementInputs = newElementInputs - nsKey
                                        }
                                    }
                                    +"+ Add"
                                }
                            }
                        }
                    }

                    // Add Namespace Row
                    div {
                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                        input {
                            css {
                                flexGrow = number(1.0)
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 12.px
                                padding = Padding(5.px, 8.px)
                            }
                            placeholder = "Add another namespace (e.g. org.iso.18013.5.1.aamva)..."
                            value = newNamespaceInputs[docReq.id] ?: ""
                            onChange = { ev -> newNamespaceInputs = newNamespaceInputs + (docReq.id to ev.target.value) }
                        }
                        button {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 6.px
                                border = None.none
                                background = Color(VerifierColors.SLATE_700)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val nsName = (newNamespaceInputs[docReq.id] ?: "").trim()
                                if (nsName.isNotEmpty() && docReq.namespaces.none { it.name == nsName }) {
                                    updateDoc(docIdx) { d -> d.copy(namespaces = d.namespaces + NamespaceConfig(nsName, emptyList())) }
                                    newNamespaceInputs = newNamespaceInputs - docReq.id
                                }
                            }
                            +"+ Add Namespace"
                        }
                        val hasChv1 = docReq.namespaces.any { ns ->
                            ns.name == ISO_23220_5_CHV_1_NAMESPACE &&
                                ns.elements.any { it.name == ISO_23220_5_CHV_1_DATA_ELEMENT }
                        }
                        if (knownDocType?.mdocDocumentType?.supportsPortraitImageEquivalence != null && !hasChv1) {
                            button {
                                css {
                                    padding = Padding(6.px, 12.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                                    background = Color("#0c4a6e")
                                    color = Color(VerifierColors.SKY_400)
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                title = "Add ISO/IEC 23220-5 Portrait Image Equivalence ($ISO_23220_5_CHV_1_NAMESPACE/$ISO_23220_5_CHV_1_DATA_ELEMENT)"
                                onClick = {
                                    updateDoc(docIdx) { d ->
                                        val existingIdx = d.namespaces.indexOfFirst { it.name == ISO_23220_5_CHV_1_NAMESPACE }
                                        val chvElem = DataElementConfig(ISO_23220_5_CHV_1_DATA_ELEMENT, intentToRetain = false)
                                        val updatedNamespaces = if (existingIdx >= 0) {
                                            d.namespaces.mapIndexed { i, n ->
                                                if (i == existingIdx && n.elements.none { it.name == ISO_23220_5_CHV_1_DATA_ELEMENT }) {
                                                    n.copy(elements = n.elements + chvElem)
                                                } else {
                                                    n
                                                }
                                            }
                                        } else {
                                            d.namespaces + NamespaceConfig(ISO_23220_5_CHV_1_NAMESPACE, listOf(chvElem))
                                        }
                                        d.copy(namespaces = updatedNamespaces)
                                    }
                                }
                                +"+ CHV_1"
                            }
                        }
                    }

                    if (docReq.alternativeDataElements.isNotEmpty()) {
                        div {
                            css {
                                background = Color("#0c4a6e")
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                                borderRadius = 8.px
                                padding = Padding(8.px, 12.px)
                                display = Display.flex
                                justifyContent = JustifyContent.spaceBetween
                                alignItems = AlignItems.center
                                gap = 8.px
                                flexWrap = FlexWrap.wrap
                            }
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                span {
                                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                                    +"Alternative Data Elements (${docReq.alternativeDataElements.size})"
                                }
                                for (alt in docReq.alternativeDataElements) {
                                    val targetSets = alt.alternativeSets.joinToString(" OR ") { set ->
                                        set.joinToString(" + ") { "${it.namespace}/${it.elementIdentifier}" }
                                    }
                                    span {
                                        css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100) }
                                        +"${alt.requestedElement.namespace}/${alt.requestedElement.elementIdentifier} → $targetSets"
                                    }
                                }
                            }
                            button {
                                css {
                                    padding = Padding(4.px, 10.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.SKY_400)
                                    fontSize = 11.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    expandedAdvancedTab = expandedAdvancedTab + (docReq.id to "constraints")
                                }
                                +"Edit →"
                            }
                        }
                    }
                }

                // DocRequestInfo Feature Tabs Bar (Encrypted Docs, Tx Data, ZKP, Constraints/AKI/Alternatives)
                div {
                    css {
                        borderTop = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        paddingTop = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 10.px
                    }
                    div {
                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                        val constraintCount = docReq.alternativeDataElements.size +
                            docReq.dataElementIdentifierMapping.size +
                            docReq.otherInfo.size +
                            (if (docReq.issuerIdentifiersHex.isNotBlank()) 1 else 0) +
                            (if (docReq.uniqueDocSetRequired != "default") 1 else 0) +
                            (if (docReq.maximumResponseSize.isNotBlank()) 1 else 0) +
                            (if (docReq.nonKeyBoundSupported != "default") 1 else 0)
                        val advTabs = listOf(
                            "encryption" to "🔒 Encrypted Docs" + if (docReq.encryption.enabled) " (ON)" else "",
                            "tx" to "💳 Transaction Data" + if (docReq.transactionData.isNotEmpty()) " (${docReq.transactionData.size})" else "",
                            "zkp" to "🛡 ZKP" + if (docReq.zkEnabled) " (ON)" else "",
                            "constraints" to "⚖ Constraints, AKI & Alternatives" + if (constraintCount > 0) " ($constraintCount)" else "",
                        )
                        for ((tabKey, tabLabel) in advTabs) {
                            val isActive = activeAdvTab == tabKey
                            button {
                                css {
                                    padding = Padding(6.px, 10.px)
                                    borderRadius = 6.px
                                    border = Border(
                                        1.px,
                                        LineStyle.solid,
                                        Color(if (isActive) VerifierColors.SKY_400 else VerifierColors.SLATE_700),
                                    )
                                    background = Color(if (isActive) "#0c4a6e" else VerifierColors.SLATE_800)
                                    color = Color(if (isActive) VerifierColors.SKY_400 else VerifierColors.SLATE_300)
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    expandedAdvancedTab = expandedAdvancedTab + (docReq.id to if (isActive) "" else tabKey)
                                }
                                +tabLabel
                            }
                        }
                    }

                    // Active Advanced Tab Body
                    when (activeAdvTab) {
                        "encryption" -> {
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    borderRadius = 8.px
                                    padding = 14.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }
                                div {
                                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                    span { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.AMBER_400) }; +"ISO 18013-5 Encrypted Documents (docResponseEncryption)" }
                                    button {
                                        css {
                                            padding = Padding(5.px, 12.px)
                                            borderRadius = 6.px
                                            border = None.none
                                            background = Color(if (docReq.encryption.enabled) VerifierColors.EMERALD_600 else VerifierColors.SLATE_700)
                                            color = Color("#ffffff")
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            val willEnable = !docReq.encryption.enabled
                                            if (!willEnable) {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        encryption = d.encryption.copy(
                                                            enabled = false,
                                                            recipientPrivateKey = null,
                                                        )
                                                    )
                                                }
                                            } else if (docReq.encryption.mode == "ephemeral" && docReq.encryption.recipientPrivateKey == null) {
                                                mainScope.launch {
                                                    val p256Key = Crypto.createEcPrivateKey(EcCurve.P256)
                                                    val defaultNonce = Crypto.secureRandom.nextBytes(16).toHex()
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(
                                                            encryption = d.encryption.copy(
                                                                enabled = true,
                                                                recipientPrivateKey = p256Key,
                                                                nonceHex = d.encryption.nonceHex.ifBlank { defaultNonce },
                                                            )
                                                        )
                                                    }
                                                }
                                            } else {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(encryption = d.encryption.copy(enabled = willEnable))
                                                }
                                            }
                                        }
                                        +if (docReq.encryption.enabled) "✓ Enabled" else "Enable Encrypted Response"
                                    }
                                }

                                if (docReq.readerAuthKeyRef != null) {
                            span {
                                css { background = Color("#0c4a6e"); color = Color(VerifierColors.SKY_400); padding = Padding(3.px, 8.px); borderRadius = 6.px; fontSize = 11.px; fontWeight = FontWeight.bold }
                                +"🔑 Doc ReaderAuth"
                            }
                        }
                        if (docReq.encryption.enabled) {
                                    p {
                                        css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                                        +"Uses HPKE DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM per ISO/IEC 18013-5 Second Edition."
                                    }
                                    div {
                                        css { display = Display.flex; gap = 8.px }
                                        button {
                                            css {
                                                padding = Padding(5.px, 10.px)
                                                borderRadius = 6.px
                                                border = None.none
                                                background = Color(if (docReq.encryption.mode == "ephemeral") VerifierColors.BLUE_600 else VerifierColors.SLATE_700)
                                                color = Color("#ffffff")
                                                fontSize = 12.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                if (docReq.encryption.recipientPrivateKey == null) {
                                                    mainScope.launch {
                                                        val fresh = Crypto.createEcPrivateKey(EcCurve.P256)
                                                        updateDoc(docIdx) { d ->
                                                            d.copy(
                                                                encryption = d.encryption.copy(
                                                                    mode = "ephemeral",
                                                                    recipientPrivateKey = fresh,
                                                                )
                                                            )
                                                        }
                                                    }
                                                } else {
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(encryption = d.encryption.copy(mode = "ephemeral"))
                                                    }
                                                }
                                            }
                                            +"Auto P-256 Ephemeral (Auto-Decrypt)"
                                        }
                                        button {
                                            css {
                                                padding = Padding(5.px, 10.px)
                                                borderRadius = 6.px
                                                border = None.none
                                                background = Color(if (docReq.encryption.mode == "custom") VerifierColors.BLUE_600 else VerifierColors.SLATE_700)
                                                color = Color("#ffffff")
                                                fontSize = 12.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        encryption = d.encryption.copy(
                                                            mode = "custom",
                                                            recipientPrivateKey = null,
                                                        )
                                                    )
                                                }
                                            }
                                            +"Custom Public Key / Cert Chain"
                                        }
                                    }

                                    if (docReq.encryption.mode == "ephemeral") {
                                        div {
                                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; background = Color(VerifierColors.SLATE_900); padding = 10.px; borderRadius = 6.px }
                                            span {
                                                css { fontSize = 12.px; color = Color(VerifierColors.EMERALD_400) }
                                                +"P-256 Receiver Key Ready: ${docReq.encryption.recipientPrivateKey != null}"
                                            }
                                            button {
                                                css {
                                                    padding = Padding(4.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = None.none
                                                    background = Color(VerifierColors.SLATE_700)
                                                    color = Color(VerifierColors.SLATE_100)
                                                    fontSize = 11.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    mainScope.launch {
                                                        val fresh = Crypto.createEcPrivateKey(EcCurve.P256)
                                                        updateDoc(docIdx) { d ->
                                                            d.copy(encryption = d.encryption.copy(recipientPrivateKey = fresh))
                                                        }
                                                    }
                                                }
                                                +"🔄 Regenerate Keypair"
                                            }
                                        }
                                    } else {
                                        textarea {
                                            css {
                                                width = 100.pct
                                                height = 64.px
                                                background = Color(VerifierColors.SLATE_900)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                borderRadius = 6.px
                                                color = Color(VerifierColors.SLATE_100)
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                padding = 8.px
                                            }
                                            placeholder = "Recipient P-256 Public Key (COSE Hex, JWK JSON, or PEM)..."
                                            value = docReq.encryption.customPublicKeyText
                                            onChange = { ev ->
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(customPublicKeyText = ev.target.value)) }
                                            }
                                        }
                                        textarea {
                                            css {
                                                width = 100.pct
                                                height = 64.px
                                                background = Color(VerifierColors.SLATE_900)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                borderRadius = 6.px
                                                color = Color(VerifierColors.SLATE_100)
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                padding = 8.px
                                            }
                                            placeholder = "Optional recipientCertificate X.509 PEM chain..."
                                            value = docReq.encryption.customCertChainPem
                                            onChange = { ev ->
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(customCertChainPem = ev.target.value)) }
                                            }
                                        }
                                    }

                                    div {
                                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                                        span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }; +"Encryption Nonce Hex:" }
                                        input {
                                            css {
                                                flexGrow = number(1.0)
                                                background = Color(VerifierColors.SLATE_900)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                borderRadius = 6.px
                                                color = Color(VerifierColors.SLATE_100)
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                padding = Padding(4.px, 8.px)
                                            }
                                            value = docReq.encryption.nonceHex
                                            onChange = { ev ->
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(nonceHex = ev.target.value)) }
                                            }
                                        }
                                        button {
                                            css { padding = Padding(4.px, 8.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_100); fontSize = 11.px; cursor = Cursor.pointer }
                                            onClick = {
                                                val nonce = Crypto.secureRandom.nextBytes(16).toHex()
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(nonceHex = nonce)) }
                                            }
                                            +"🎲 Nonce"
                                        }
                                    }
                                }
                            }
                        }

                        "tx" -> {
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    borderRadius = 8.px
                                    padding = 14.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }
                                h4 { css { margin = 0.px; fontSize = 13.px; color = Color(VerifierColors.EMERALD_400) }; +"Transaction Data (`DocRequestInfo.transactionData`)" }

                                // Configured Transaction Items
                                docReq.transactionData.forEachIndexed { txIdx, tx ->
                                    div {
                                        key = tx.id
                                        css {
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = 10.px
                                            display = Display.flex
                                            flexDirection = FlexDirection.column
                                            gap = 6.px
                                        }
                                        div {
                                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                                            span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }; +"${tx.displayName} (${tx.typeIdentifier})" }
                                            button {
                                                css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer; fontSize = 12.px }
                                                onClick = {
                                                    updateDoc(docIdx) { d ->
                                                        val nextTx = d.transactionData.filterIndexed { i, _ -> i != txIdx }
                                                        d.copy(
                                                            transactionData = nextTx,
                                                            namespaces = syncTransactionNamespace(d.namespaces, nextTx),
                                                        )
                                                    }
                                                }
                                                +"Remove"
                                            }
                                        }
                                        val txErrKey = "${docReq.id}:$txIdx"
                                        textarea {
                                            css {
                                                width = 100.pct
                                                height = 80.px
                                                background = Color(VerifierColors.SLATE_800)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                borderRadius = 6.px
                                                color = Color(VerifierColors.SLATE_100)
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                padding = 8.px
                                            }
                                            value = tx.cdnText
                                            onChange = { ev ->
                                                val txt = ev.target.value
                                                val newHex = try {
                                                    val parsedHex = Cbor.encode(Cdn.parse(txt)).toHex()
                                                    txEditorErrors = txEditorErrors - txErrKey
                                                    parsedHex
                                                } catch (e: Throwable) {
                                                    txEditorErrors = txEditorErrors + (txErrKey to "Invalid CDN syntax: ${e.message ?: e}")
                                                    ""
                                                }
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        transactionData = d.transactionData.mapIndexed { i, t ->
                                                            if (i == txIdx) t.copy(cdnText = txt, cborHex = newHex) else t
                                                        }
                                                    )
                                                }
                                            }
                                        }
                                        txEditorErrors[txErrKey]?.let { err ->
                                            div {
                                                css { fontSize = 11.px; color = Color(VerifierColors.RED_400) }
                                                +err
                                            }
                                        }
                                    }
                                }

                                // Quick Add Payment Transaction
                                div {
                                    css { background = Color(VerifierColors.SLATE_900); padding = 10.px; borderRadius = 6.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }; +"+ Add Payment Transaction (urn:eudi:sca:payment:1)" }
                                    div {
                                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px; alignItems = AlignItems.center }
                                        input {
                                            css { width = 90.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 12.px }
                                            placeholder = "Amount"
                                            value = payAmounts[docReq.id] ?: "42.50"
                                            onChange = { ev -> payAmounts = payAmounts + (docReq.id to ev.target.value) }
                                        }
                                        input {
                                            css { width = 70.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 12.px }
                                            placeholder = "Currency"
                                            value = payCurrencies[docReq.id] ?: "USD"
                                            onChange = { ev -> payCurrencies = payCurrencies + (docReq.id to ev.target.value) }
                                        }
                                        input {
                                            css { flexGrow = number(1.0); minWidth = 120.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 12.px }
                                            placeholder = "Payee Name"
                                            value = payPayees[docReq.id] ?: "Multipaz Coffee"
                                            onChange = { ev -> payPayees = payPayees + (docReq.id to ev.target.value) }
                                        }
                                        label {
                                            css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                                            input {
                                                type = "checkbox".unsafeCast<InputType>()
                                                checked = payTips[docReq.id] ?: false
                                                onChange = { ev -> payTips = payTips + (docReq.id to ev.target.checked) }
                                            }
                                            +"Tip Requested"
                                        }
                                        button {
                                            css { padding = Padding(5.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.EMERALD_600); color = Color("#ffffff"); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                                            onClick = {
                                                val amt = (payAmounts[docReq.id] ?: "42.50").toDoubleOrNull() ?: 42.50
                                                val curr = (payCurrencies[docReq.id] ?: "USD").uppercase().take(3).ifEmpty { "USD" }
                                                val payee = (payPayees[docReq.id] ?: "Multipaz Coffee").ifBlank { "Merchant" }
                                                val txIdStr = "tx-${Crypto.secureRandom.nextBytes(4).toHex()}"
                                                val item = buildPaymentTransactionCbor(
                                                    transactionId = txIdStr,
                                                    currency = curr,
                                                    amount = amt,
                                                    payeeName = payee,
                                                    payeeId = "merchant-1",
                                                    tipRequested = payTips[docReq.id] ?: false,
                                                )
                                                val newEntry = TransactionDataEntryConfig(
                                                    typeIdentifier = "urn:eudi:sca:payment:1",
                                                    displayName = "Payment",
                                                    cborHex = Cbor.encode(item).toHex(),
                                                    cdnText = Cdn.encode(item, CdnGeneratorOptions.Pretty),
                                                )
                                                updateDoc(docIdx) { d ->
                                                    val nextTx = d.transactionData + newEntry
                                                    d.copy(transactionData = nextTx, namespaces = syncTransactionNamespace(d.namespaces, nextTx))
                                                }
                                            }
                                            +"+ Add Payment"
                                        }
                                    }
                                }

                                // Quick Add Ping Transaction & Custom CBOR
                                div {
                                    css { background = Color(VerifierColors.SLATE_900); padding = 10.px; borderRadius = 6.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }; +"+ Add Ping Transaction (org.multipaz.transaction.ping)" }
                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                        input {
                                            css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 12.px }
                                            placeholder = "Ping string"
                                            value = pingTexts[docReq.id] ?: "hello-verifier"
                                            onChange = { ev -> pingTexts = pingTexts + (docReq.id to ev.target.value) }
                                        }
                                        input {
                                            css { width = 130.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; padding = Padding(4.px, 6.px); fontSize = 12.px }
                                            placeholder = "Blob hex (opt)"
                                            value = pingBlobs[docReq.id] ?: "010203"
                                            onChange = { ev -> pingBlobs = pingBlobs + (docReq.id to ev.target.value) }
                                        }
                                        button {
                                            css { padding = Padding(5.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.BLUE_600); color = Color("#ffffff"); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                                            onClick = {
                                                val item = buildPingTransactionCbor(
                                                    text = pingTexts[docReq.id] ?: "hello-verifier",
                                                    blobHex = pingBlobs[docReq.id] ?: "010203",
                                                )
                                                val newEntry = TransactionDataEntryConfig(
                                                    typeIdentifier = "org.multipaz.transaction.ping",
                                                    displayName = "Ping",
                                                    cborHex = Cbor.encode(item).toHex(),
                                                    cdnText = Cdn.encode(item, CdnGeneratorOptions.Pretty),
                                                )
                                                updateDoc(docIdx) { d ->
                                                    val nextTx = d.transactionData + newEntry
                                                    d.copy(transactionData = nextTx, namespaces = syncTransactionNamespace(d.namespaces, nextTx))
                                                }
                                            }
                                            +"+ Add Ping"
                                        }
                                    }

                                    // Arbitrary Custom Transaction Type
                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; marginTop = 4.px }
                                        input {
                                            css { width = 180.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; padding = Padding(4.px, 6.px); fontSize = 11.px }
                                            placeholder = "Custom tx type id..."
                                            value = customTxId[docReq.id] ?: ""
                                            onChange = { ev -> customTxId = customTxId + (docReq.id to ev.target.value) }
                                        }
                                        input {
                                            css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; padding = Padding(4.px, 6.px); fontSize = 11.px }
                                            placeholder = "Payload CDN (e.g. {\"key\": \"value\"})"
                                            value = customTxCdn[docReq.id] ?: ""
                                            onChange = { ev -> customTxCdn = customTxCdn + (docReq.id to ev.target.value) }
                                        }
                                        button {
                                            css { padding = Padding(5.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                                            onClick = {
                                                val idStr = (customTxId[docReq.id] ?: "").trim()
                                                val cdnStr = (customTxCdn[docReq.id] ?: "").trim()
                                                if (idStr.isEmpty() || cdnStr.isEmpty()) {
                                                    customTxError = customTxError + (docReq.id to "Enter both a transaction type ID and a CDN payload.")
                                                } else {
                                                    try {
                                                        val parsed = Cdn.parse(cdnStr)
                                                        val newEntry = TransactionDataEntryConfig(
                                                            typeIdentifier = idStr,
                                                            displayName = idStr,
                                                            cborHex = Cbor.encode(parsed).toHex(),
                                                            cdnText = Cdn.encode(parsed, CdnGeneratorOptions.Pretty),
                                                        )
                                                        updateDoc(docIdx) { d ->
                                                            val nextTx = d.transactionData + newEntry
                                                            d.copy(transactionData = nextTx, namespaces = syncTransactionNamespace(d.namespaces, nextTx))
                                                        }
                                                        customTxError = customTxError - docReq.id
                                                    } catch (e: Throwable) {
                                                        customTxError = customTxError + (docReq.id to "Invalid custom CDN payload: ${e.message ?: e}")
                                                    }
                                                }
                                            }
                                            +"+ Add Custom"
                                        }
                                        customTxError[docReq.id]?.let { err ->
                                            div {
                                                css { width = 100.pct; fontSize = 11.px; color = Color(VerifierColors.RED_400) }
                                                +err
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        "zkp" -> {
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    borderRadius = 8.px
                                    padding = 14.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }
                                div {
                                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                                    label {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                                        input {
                                            type = "checkbox".unsafeCast<InputType>()
                                            checked = docReq.zkEnabled
                                            onChange = { ev -> updateDoc(docIdx) { it.copy(zkEnabled = ev.target.checked) } }
                                        }
                                        +"Enable Zero-Knowledge Proof (`zkRequest`)"
                                    }
                                    if (docReq.zkEnabled) {
                                        label {
                                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                                            input {
                                                type = "checkbox".unsafeCast<InputType>()
                                                checked = docReq.zkRequired
                                                onChange = { ev -> updateDoc(docIdx) { it.copy(zkRequired = ev.target.checked) } }
                                            }
                                            +"zkRequired"
                                        }
                                    }
                                }
                                if (docReq.zkEnabled) {
                                    div {
                                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                        for (spec in props.longfellowCircuits) {
                                            val chosen = spec.id in docReq.selectedZkCircuitIds
                                            button {
                                                css {
                                                    padding = Padding(4.px, 8.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(if (chosen) VerifierColors.VIOLET_400 else VerifierColors.SLATE_600))
                                                    background = Color(if (chosen) "#4c1d95" else VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SLATE_100)
                                                    fontSize = 11.px
                                                    fontFamily = FontFamily.monospace
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    updateDoc(docIdx) { d ->
                                                        val next = if (chosen) d.selectedZkCircuitIds - spec.id else d.selectedZkCircuitIds + spec.id
                                                        d.copy(selectedZkCircuitIds = next)
                                                    }
                                                }
                                                +spec.id
                                            }
                                        }
                                    }
                                    div {
                                        css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                                        +"Note: Client-side ZKP verification pending WASM support (proof structures will still be inspected in Results)."
                                    }
                                }
                            }
                        }

                        "constraints" -> {
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    borderRadius = 8.px
                                    padding = 14.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 12.px
                                }

                                // uniqueDocSetRequired, nonKeyBoundSupported, maximumResponseSize
                                div {
                                    css {
                                        display = Display.grid
                                        gridTemplateColumns = "repeat(auto-fit, minmax(170px, 1fr))".unsafeCast<GridTemplateColumns>()
                                        gap = 8.px
                                    }
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"uniqueDocSetRequired" }
                                        select {
                                            css { background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(5.px, 8.px); borderRadius = 6.px; fontSize = 12.px }
                                            value = docReq.uniqueDocSetRequired
                                            onChange = { ev -> updateDoc(docIdx) { it.copy(uniqueDocSetRequired = ev.target.value) } }
                                            option { value = "default"; +"Unspecified" }
                                            option { value = "true"; +"true" }
                                            option { value = "false"; +"false (multiple)" }
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"nonKeyBoundSupported" }
                                        select {
                                            css { background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(5.px, 8.px); borderRadius = 6.px; fontSize = 12.px }
                                            value = docReq.nonKeyBoundSupported
                                            onChange = { ev -> updateDoc(docIdx) { it.copy(nonKeyBoundSupported = ev.target.value) } }
                                            option { value = "default"; +"Unspecified (Key-bound)" }
                                            option { value = "true"; +"true (Keyless accepted)" }
                                            option { value = "false"; +"false (Key-bound only)" }
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"maximumResponseSize" }
                                        input {
                                            css { background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(5.px, 8.px); borderRadius = 6.px; fontSize = 12.px }
                                            placeholder = "Bytes (opt)"
                                            value = docReq.maximumResponseSize
                                            onChange = { ev -> updateDoc(docIdx) { it.copy(maximumResponseSize = ev.target.value) } }
                                        }
                                    }
                                }
                                if (docReq.docType == "org.iso.18013.5.1.mDL" && docReq.nonKeyBoundSupported == "true") {
                                    div {
                                        css { color = Color(VerifierColors.AMBER_400); fontSize = 11.px; fontWeight = FontWeight.bold }
                                        +"⚠️ mDL (`org.iso.18013.5.1.mDL`) disallows `nonKeyBoundSupported = true` per ISO 18013-5."
                                    }
                                }

                                // issuerIdentifiers + AKI Extractor
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"issuerIdentifiers (Authority / Subject Key Identifier hex list)" }
                                    textarea {
                                        css { width = 100.pct; height = 56.px; background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; fontSize = 11.px; padding = 6.px; borderRadius = 6.px }
                                        placeholder = "One AKI hex per line or comma-separated..."
                                        value = docReq.issuerIdentifiersHex
                                        onChange = { ev -> updateDoc(docIdx) { it.copy(issuerIdentifiersHex = ev.target.value) } }
                                    }
                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                                        input {
                                            css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 11.px; borderRadius = 6.px }
                                            placeholder = "Extract AKI from X.509 cert (paste PEM/Hex/B64)..."
                                            value = akiCertPaste[docReq.id] ?: ""
                                            onChange = { ev -> akiCertPaste = akiCertPaste + (docReq.id to ev.target.value) }
                                        }
                                        button {
                                            css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                                            onClick = {
                                                try {
                                                    val chain = parseX509CertChainFromInput(akiCertPaste[docReq.id] ?: "")
                                                    val skiHex = chain.certificates.first().subjectKeyIdentifier?.toHex()
                                                        ?: throw IllegalArgumentException("Certificate has no SubjectKeyIdentifier")
                                                    val updated = listOf(docReq.issuerIdentifiersHex.trim(), skiHex)
                                                        .filter { it.isNotEmpty() }
                                                        .joinToString("\n")
                                                    updateDoc(docIdx) { d -> d.copy(issuerIdentifiersHex = updated) }
                                                    akiCertPaste = akiCertPaste - docReq.id
                                                    akiError = akiError - docReq.id
                                                } catch (e: Throwable) {
                                                    akiError = akiError + (docReq.id to (e.message ?: "Failed to parse certificate"))
                                                }
                                            }
                                            +"+ Extract AKI"
                                        }
                                        label {
                                            css { padding = Padding(4.px, 10.px); borderRadius = 6.px; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SLATE_100); fontSize = 11.px; cursor = Cursor.pointer }
                                            +"📁 Cert File"
                                            input {
                                                type = "file".unsafeCast<InputType>()
                                                css { display = None.none }
                                                onChange = { ev ->
                                                    val files = ev.target.asDynamic().files
                                                    if (files != null && files.length > 0) {
                                                        val f = files[0].unsafeCast<File>()
                                                        if (f.size.toDouble() > MAX_CERT_FILE_BYTES) {
                                                            akiError = akiError + (docReq.id to "Certificate file exceeds maximum allowed size (2 MiB)")
                                                        } else {
                                                            val r = FileReader()
                                                            r.asDynamic().onload = {
                                                                try {
                                                                    val buf = r.result.unsafeCast<js.buffer.ArrayBuffer>()
                                                                    val bytes = Int8Array(buf).toByteArray()
                                                                    val txt = bytes.decodeToString()
                                                                    val chain = if (txt.contains("-----BEGIN")) {
                                                                        parseX509CertChainFromInput(txt)
                                                                    } else {
                                                                        parseX509CertChainFromInput(bytes.toHex())
                                                                    }
                                                                    val skiHex = chain.certificates.first().subjectKeyIdentifier?.toHex()
                                                                        ?: throw IllegalArgumentException("Certificate has no SKI")
                                                                    val updated = listOf(docReq.issuerIdentifiersHex.trim(), skiHex)
                                                                        .filter { it.isNotEmpty() }
                                                                        .joinToString("\n")
                                                                    updateDoc(docIdx) { d -> d.copy(issuerIdentifiersHex = updated) }
                                                                    akiError = akiError - docReq.id
                                                                } catch (e: Throwable) {
                                                                    akiError = akiError + (docReq.id to (e.message ?: "Invalid cert file"))
                                                                }
                                                            }
                                                            r.asDynamic().onerror = {
                                                                akiError = akiError + (docReq.id to "Failed to read selected certificate file")
                                                            }
                                                            r.readAsArrayBuffer(f)
                                                        }
                                                    }
                                                    ev.target.asDynamic().value = ""
                                                }
                                            }
                                        }
                                    }
                                    akiError[docReq.id]?.let { err ->
                                        div { css { color = Color(VerifierColors.RED_400); fontSize = 11.px }; +err }
                                    }
                                }

                                // dataElementIdentifierMapping (SD-JWT claim path mapping)
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    div {
                                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"dataElementIdentifierMapping (SD-JWT claim paths)" }
                                        button {
                                            css { padding = Padding(3.px, 8.px); borderRadius = 4.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                                            onClick = {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(dataElementIdentifierMapping = d.dataElementIdentifierMapping + MappingEntryConfig("given_name", "[\"given_name\"]"))
                                                }
                                            }
                                            +"+ Add Mapping"
                                        }
                                    }
                                    docReq.dataElementIdentifierMapping.forEachIndexed { mIdx, mapping ->
                                        div {
                                            key = "map-$mIdx"
                                            css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                                            input {
                                                css { width = 140.px; background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 11.px; fontFamily = FontFamily.monospace }
                                                value = mapping.dataElementName
                                                onChange = { ev ->
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(dataElementIdentifierMapping = d.dataElementIdentifierMapping.mapIndexed { i, m ->
                                                            if (i == mIdx) m.copy(dataElementName = ev.target.value) else m
                                                        })
                                                    }
                                                }
                                            }
                                            input {
                                                css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.EMERALD_400); padding = Padding(4.px, 6.px); fontSize = 11.px; fontFamily = FontFamily.monospace }
                                                value = mapping.jsonPathText
                                                onChange = { ev ->
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(dataElementIdentifierMapping = d.dataElementIdentifierMapping.mapIndexed { i, m ->
                                                            if (i == mIdx) m.copy(jsonPathText = ev.target.value) else m
                                                        })
                                                    }
                                                }
                                            }
                                            button {
                                                css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer }
                                                onClick = {
                                                    updateDoc(docIdx) { d -> d.copy(dataElementIdentifierMapping = d.dataElementIdentifierMapping.filterIndexed { i, _ -> i != mIdx }) }
                                                }
                                                +"×"
                                            }
                                        }
                                    }
                                }

                                // alternativeDataElements
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    div {
                                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"alternativeDataElements" }
                                        button {
                                            css { padding = Padding(3.px, 8.px); borderRadius = 4.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                                            onClick = {
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        alternativeDataElements = d.alternativeDataElements + AlternativeDataElementConfig(
                                                            requestedElement = ElementRefConfig("org.iso.18013.5.1", "age_over_18"),
                                                            alternativeSets = listOf(listOf(ElementRefConfig("org.iso.18013.5.1", "birth_date"))),
                                                        )
                                                    )
                                                }
                                            }
                                            +"+ Add Alternative"
                                        }
                                    }
                                    docReq.alternativeDataElements.forEachIndexed { aIdx, alt ->
                                        div {
                                            key = "alt-$aIdx"
                                            css { background = Color(VerifierColors.SLATE_900); padding = 8.px; borderRadius = 6.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                            div {
                                                css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                                                span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"Replace:" }
                                                input {
                                                    css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(3.px, 6.px); fontSize = 11.px; fontFamily = FontFamily.monospace }
                                                    value = "${alt.requestedElement.namespace}/${alt.requestedElement.elementIdentifier}"
                                                    onChange = { ev ->
                                                        val parts = ev.target.value.split("/", limit = 2)
                                                        val ref = ElementRefConfig(parts.getOrElse(0) { "" }, parts.getOrElse(1) { "" })
                                                        updateDoc(docIdx) { d ->
                                                            d.copy(alternativeDataElements = d.alternativeDataElements.mapIndexed { i, a ->
                                                                if (i == aIdx) a.copy(requestedElement = ref) else a
                                                            })
                                                        }
                                                    }
                                                }
                                                button {
                                                    css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer }
                                                    onClick = {
                                                        updateDoc(docIdx) { d -> d.copy(alternativeDataElements = d.alternativeDataElements.filterIndexed { i, _ -> i != aIdx }) }
                                                    }
                                                    +"×"
                                                }
                                            }
                                            alt.alternativeSets.forEachIndexed { sIdx, set ->
                                                div {
                                                    css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; marginLeft = 12.px }
                                                    span { css { fontSize = 11.px; color = Color(VerifierColors.EMERALD_400) }; +"Opt ${sIdx + 1}:" }
                                                    input {
                                                        css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(3.px, 6.px); fontSize = 11.px; fontFamily = FontFamily.monospace }
                                                        placeholder = "Comma-separated namespace/element pairs"
                                                        value = set.joinToString(", ") { "${it.namespace}/${it.elementIdentifier}" }
                                                        onChange = { ev ->
                                                            val parsedSet = ev.target.value.split(",").mapNotNull { tok ->
                                                                val p = tok.trim().split("/", limit = 2)
                                                                if (p.size == 2) ElementRefConfig(p[0].trim(), p[1].trim()) else null
                                                            }
                                                            updateDoc(docIdx) { d ->
                                                                d.copy(alternativeDataElements = d.alternativeDataElements.mapIndexed { i, a ->
                                                                    if (i == aIdx) a.copy(alternativeSets = a.alternativeSets.mapIndexed { k, s -> if (k == sIdx) parsedSet else s }) else a
                                                                })
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                // Custom DocRequestInfo.otherInfo (CDN values)
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    div {
                                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"DocRequestInfo.otherInfo (Key + CDN Value)" }
                                        button {
                                            css { padding = Padding(3.px, 8.px); borderRadius = 4.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                                            onClick = {
                                                updateDoc(docIdx) { d -> d.copy(otherInfo = d.otherInfo + OtherInfoEntryConfig("customKey", "\"customValue\"")) }
                                            }
                                            +"+ Add Entry"
                                        }
                                    }
                                    docReq.otherInfo.forEachIndexed { oIdx, entry ->
                                        div {
                                            key = "other-$oIdx"
                                            css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                                            input {
                                                css { width = 140.px; background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 11.px; fontFamily = FontFamily.monospace }
                                                value = entry.key
                                                onChange = { ev ->
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(otherInfo = d.otherInfo.mapIndexed { i, o -> if (i == oIdx) o.copy(key = ev.target.value) else o })
                                                    }
                                                }
                                            }
                                            input {
                                                css { flexGrow = number(1.0); background = Color(VerifierColors.SLATE_900); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.EMERALD_400); padding = Padding(4.px, 6.px); fontSize = 11.px; fontFamily = FontFamily.monospace }
                                                value = entry.cdnValue
                                                onChange = { ev ->
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(otherInfo = d.otherInfo.mapIndexed { i, o -> if (i == oIdx) o.copy(cdnValue = ev.target.value) else o })
                                                    }
                                                }
                                            }
                                            button {
                                                css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer }
                                                onClick = {
                                                    updateDoc(docIdx) { d -> d.copy(otherInfo = d.otherInfo.filterIndexed { i, _ -> i != oIdx }) }
                                                }
                                                +"×"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Collapsible DeviceRequestInfo (UseCases & DocumentSets)
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                label {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = config.deviceRequestInfoEnabled
                        onChange = { ev ->
                            val enabled = ev.target.checked
                            val uc = if (enabled && config.useCases.isEmpty()) {
                                listOf(UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(config.docRequests.indices.toList()))))
                            } else {
                                config.useCases
                            }
                            props.onChangeConfig(config.copy(deviceRequestInfoEnabled = enabled, useCases = uc))
                        }
                    }
                    +"Explicit DeviceRequestInfo (UseCases & Purpose Hints)"
                }
                button {
                    css { padding = Padding(4.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.SLATE_800); color = Color(VerifierColors.SLATE_300); fontSize = 12.px; cursor = Cursor.pointer }
                    onClick = { showUseCasesPanel = !showUseCasesPanel }
                    +if (showUseCasesPanel) "Hide Details ▲" else "Configure UseCases ▼"
                }
            }

            if (hasMissingV11UseCases(config)) {
                div {
                    css {
                        color = Color(VerifierColors.AMBER_400)
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                    }
                    +(
                        "⚠️ ISO 18013-5 v1.1 requires `DeviceRequestInfo` with at least one `UseCase`. " +
                            "Enable Explicit DeviceRequestInfo and configure UseCases (a default mandatory " +
                            "UseCase is synthesized automatically in the meantime)."
                        )
                }
            }

            if (showUseCasesPanel) {
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                    span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }; +"UseCases group acceptable DocumentSet combinations for v1.1 requests." }
                    button {
                        css { padding = Padding(5.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.BLUE_600); color = Color("#ffffff"); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                        onClick = {
                            val next = config.useCases + UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(config.docRequests.indices.toList())))
                            props.onChangeConfig(config.copy(deviceRequestInfoEnabled = true, useCases = next))
                        }
                        +"+ Add UseCase"
                    }
                }

                config.useCases.forEachIndexed { ucIdx, uc ->
                    div {
                        key = uc.id
                        css { background = Color(VerifierColors.SLATE_800); padding = 12.px; borderRadius = 8.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                            label {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                input {
                                    type = "checkbox".unsafeCast<InputType>()
                                    checked = uc.mandatory
                                    onChange = { ev ->
                                        val nextUcs = config.useCases.mapIndexed { i, u -> if (i == ucIdx) u.copy(mandatory = ev.target.checked) else u }
                                        props.onChangeConfig(config.copy(useCases = nextUcs))
                                    }
                                }
                                +"UseCase #$ucIdx (mandatory)"
                            }
                            if (config.useCases.size > 1) {
                                button {
                                    css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); fontSize = 11.px; cursor = Cursor.pointer }
                                    onClick = {
                                        props.onChangeConfig(config.copy(useCases = config.useCases.filterIndexed { i, _ -> i != ucIdx }))
                                    }
                                    +"Remove UseCase"
                                }
                            }
                        }

                        // DocumentSets
                        uc.documentSets.forEachIndexed { dsIdx, ds ->
                            div {
                                key = "ds-$dsIdx"
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 8.px; alignItems = AlignItems.center; background = Color(VerifierColors.SLATE_900); padding = 8.px; borderRadius = 6.px }
                                span { css { fontSize = 11.px; color = Color(VerifierColors.EMERALD_400); fontWeight = FontWeight.bold }; +"Option ${dsIdx + 1}:" }
                                config.docRequests.forEachIndexed { dIdx, dr ->
                                    val checked = dIdx in ds.docRequestIds
                                    label {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                                        input {
                                            type = "checkbox".unsafeCast<InputType>()
                                            this.checked = checked
                                            onChange = { ev ->
                                                val nextIds = if (ev.target.checked) (ds.docRequestIds + dIdx).distinct().sorted()
                                                else ds.docRequestIds.filter { it != dIdx }
                                                val nextUcs = config.useCases.mapIndexed { i, u ->
                                                    if (i == ucIdx) u.copy(documentSets = u.documentSets.mapIndexed { k, s -> if (k == dsIdx) s.copy(docRequestIds = nextIds) else s })
                                                    else u
                                                }
                                                props.onChangeConfig(config.copy(useCases = nextUcs))
                                            }
                                        }
                                        +"#$dIdx (${dr.docType.substringAfterLast('.')})"
                                    }
                                }
                            }
                        }
                        button {
                            css { alignSelf = web.cssom.AlignSelf.flexStart; padding = Padding(4.px, 8.px); borderRadius = 4.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                            onClick = {
                                val nextUcs = config.useCases.mapIndexed { i, u ->
                                    if (i == ucIdx) u.copy(documentSets = u.documentSets + DocumentSetConfig(listOf(0))) else u
                                }
                                props.onChangeConfig(config.copy(useCases = nextUcs))
                            }
                            +"+ Add DocumentSet Option"
                        }
                    }
                }
            }
        }
    }
}

private fun KeyRefs.builtinRefFor(profileId: String): String = when (profileId) {
    "p384" -> BUILTIN_P384
    "mldsa65" -> BUILTIN_ML_DSA_65
    "pqt" -> BUILTIN_PQT
    else -> "builtin:$profileId"
}
