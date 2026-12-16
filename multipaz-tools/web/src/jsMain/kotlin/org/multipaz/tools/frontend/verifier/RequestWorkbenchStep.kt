@file:OptIn(
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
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
import react.useEffect
import react.useState
import web.cssom.AlignItems
import web.cssom.AlignSelf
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
import web.cssom.WhiteSpace
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.file.File
import web.file.FileReader
import web.html.InputType

private const val MAX_REQUEST_FILE_BYTES = 512L * 1024

private const val DEFAULT_TEXT_ACCEPTANCE_SUMMARY =
    "I accept work order PLUMB-2026-0042 from Acme Plumbing Ltd. to repair the kitchen sink trap " +
        "for 2,000 Rupees on 16 October 2026."

private const val DEFAULT_TEXT_ACCEPTANCE_TEXT =
    "I accept contract number PLUMB-2026-0042 from Acme Plumbing Ltd.\n" +
        "\n" +
        "Scope of work: repair the kitchen sink trap, replace the flexible hose, and test the " +
        "drain for leaks.\n" +
        "\n" +
        "Price: 2,000 Rupees, payable on completion. No deposit is required.\n" +
        "\n" +
        "Work date: 16 October 2026, between 09:00 and 12:00. Any change to the scope, price, or " +
        "date must be agreed in writing before the change is made."

external interface RequestWorkbenchStepProps : Props {
    var config: DeviceRequestConfig
    var docTypeRepo: DocumentTypeRepository
    var longfellowCircuits: List<ZkSystemSpec>
    var poolStatuses: List<BuiltInPoolStatus>
    var importedKeys: List<ImportedReaderKey>
    var ephemeralKeys: List<EphemeralReaderKey>
    var trustedAuthorityOptions: List<TrustedAuthorityOption>
    var onChangeConfig: (DeviceRequestConfig) -> Unit
    var onBackToSelect: () -> Unit
    var onOpenKeysModal: () -> Unit
    var onOpenTrustedIssuers: (() -> Unit)?
    var onImportDeviceRequest: ((String) -> Unit)?
    var previewDeviceRequest: DataItem?
}

val RequestWorkbenchStep: FC<RequestWorkbenchStepProps> = FC { props ->
    val config = props.config
    val isRawMode = config.rawDeviceRequestCdnOverride != null
    var rawCdnText by useState(config.rawDeviceRequestCdnOverride ?: "")
    useEffect(config.rawDeviceRequestCdnOverride) {
        val ext = config.rawDeviceRequestCdnOverride
        if (ext != null && ext != rawCdnText) {
            rawCdnText = ext
        }
    }
    val (rawHasExplicitReaderAuthAll, rawCdnError) = if (isRawMode) {
        validateRawDeviceRequestCdn(rawCdnText, config.readerAuthAllKeyRefs)
    } else {
        false to ""
    }
    var newNamespaceInputs by useState<Map<String, String>>(emptyMap())
    var newElementInputs by useState<Map<String, String>>(emptyMap())
    var newSdJwtPathInputs by useState<Map<String, String>>(emptyMap())
    var expandedAdvancedTab by useState<Map<String, String>>(emptyMap()) // docId -> "" | "encryption" | "tx" | "zkp" | "constraints"
    var showUseCasesPanel by useState(false)
    var showImportPanel by useState(false)
    var importText by useState("")
    var importError by useState("")
    var expandedIssuerIds by useState<Set<String>>(emptySet())
    var akiFormatInputs by useState<Map<String, String>>(emptyMap())
    var customAkiInputs by useState<Map<String, String>>(emptyMap())
    var akiCertPaste by useState<Map<String, String>>(emptyMap())
    var expandedCertExtractors by useState<Set<String>>(emptySet())
    var akiError by useState<Map<String, String>>(emptyMap())

    // Payment / Ping quick builder fields keyed by docId
    var payAmounts by useState<Map<String, String>>(emptyMap())
    var payCurrencies by useState<Map<String, String>>(emptyMap())
    var payPayees by useState<Map<String, String>>(emptyMap())
    var payTips by useState<Map<String, Boolean>>(emptyMap())
    var pingTexts by useState<Map<String, String>>(emptyMap())
    var pingBlobs by useState<Map<String, String>>(emptyMap())
    var textAcceptanceSummaries by useState<Map<String, String>>(emptyMap())
    var textAcceptanceTexts by useState<Map<String, String>>(emptyMap())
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

    fun parseMappingPath(jsonPathText: String): List<String>? = try {
        val trimmed = jsonPathText.trim()
        if (trimmed.isEmpty() || trimmed.length > 4096) {
            null
        } else {
            validateJsonNestingDepth(trimmed)
            val arr = Json.parseToJsonElement(trimmed).jsonArray
            if (arr.isEmpty()) {
                null
            } else {
                arr.map { el -> el.jsonPrimitive.content }
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Exception) {
        null
    }

    fun sdJwtPathJson(path: List<String>): String =
        JsonArray(path.map { JsonPrimitive(it) }).toString()

    fun isSdJwtPathSelected(docReq: DocRequestConfig, path: List<String>): Boolean {
        val underscoreElems = docReq.namespaces.find { it.name == "_" }?.elements ?: return false
        val mappedName = docReq.dataElementIdentifierMapping
            .firstOrNull { parseMappingPath(it.jsonPathText) == path }
            ?.dataElementName
        val candidate = mappedName ?: sdJwtIsoElementId(path)
        return underscoreElems.any { it.name == candidate }
    }

    fun addSdJwtClaimPathToDoc(d: DocRequestConfig, path: List<String>): DocRequestConfig {
        if (path.isEmpty() || isSdJwtPathSelected(d, path)) return d
        val jsonPathStr = sdJwtPathJson(path)
        val underscoreNs = d.namespaces.find { it.name == "_" }
        val existingNames = underscoreNs?.elements?.map { it.name }?.toSet() ?: emptySet()
        val existingMappingForPath = d.dataElementIdentifierMapping
            .firstOrNull { parseMappingPath(it.jsonPathText) == path }
        val baseId = existingMappingForPath?.dataElementName ?: sdJwtIsoElementId(path)
        var elemId = baseId
        var suffix = 2
        while (elemId in existingNames || d.dataElementIdentifierMapping.any {
                it.dataElementName == elemId && parseMappingPath(it.jsonPathText) != path
            }
        ) {
            elemId = "${baseId}_$suffix"
            suffix++
        }
        val nextUnderscore = if (underscoreNs != null) {
            underscoreNs.copy(elements = underscoreNs.elements + DataElementConfig(elemId, false))
        } else {
            NamespaceConfig("_", listOf(DataElementConfig(elemId, false)))
        }
        val nextNamespaces = if (d.namespaces.any { it.name == "_" }) {
            d.namespaces.map { if (it.name == "_") nextUnderscore else it }
        } else {
            listOf(nextUnderscore) + d.namespaces
        }
        val nextMappings = d.dataElementIdentifierMapping.filterNot { it.dataElementName == elemId } +
            MappingEntryConfig(elemId, jsonPathStr)
        return d.copy(namespaces = nextNamespaces, dataElementIdentifierMapping = nextMappings)
    }

    fun removeSdJwtClaimPathFromDoc(d: DocRequestConfig, path: List<String>): DocRequestConfig {
        val mappedNames = d.dataElementIdentifierMapping
            .filter { parseMappingPath(it.jsonPathText) == path }
            .map { it.dataElementName }
            .toSet()
        val namesToRemove = if (mappedNames.isNotEmpty()) mappedNames else setOf(sdJwtIsoElementId(path))
        val nextNamespaces = d.namespaces.mapNotNull { ns ->
            if (ns.name == "_") {
                val filtered = ns.elements.filterNot { it.name in namesToRemove }
                if (filtered.isEmpty()) null else ns.copy(elements = filtered)
            } else {
                ns
            }
        }
        val nextMappings = d.dataElementIdentifierMapping.filterNot {
            it.dataElementName in namesToRemove || parseMappingPath(it.jsonPathText) == path
        }
        return d.copy(namespaces = nextNamespaces, dataElementIdentifierMapping = nextMappings)
    }

    fun toggleSdJwtClaim(docIdx: Int, path: List<String>) {
        updateDoc(docIdx) { d ->
            if (isSdJwtPathSelected(d, path)) removeSdJwtClaimPathFromDoc(d, path) else addSdJwtClaimPathToDoc(d, path)
        }
    }

    fun toggleMdocElement(docIdx: Int, nsName: String, elemName: String) {
        updateDoc(docIdx) { d ->
            val nsIdx = d.namespaces.indexOfFirst { it.name == nsName }
            if (nsIdx < 0) {
                d.copy(namespaces = d.namespaces + NamespaceConfig(nsName, listOf(DataElementConfig(elemName, false))))
            } else {
                val targetNs = d.namespaces[nsIdx]
                val exists = targetNs.elements.any { it.name == elemName }
                val nextElems = if (exists) {
                    targetNs.elements.filterNot { it.name == elemName }
                } else {
                    targetNs.elements + DataElementConfig(elemName, false)
                }
                val nextNamespaces = if (nextElems.isEmpty()) {
                    d.namespaces.filterIndexed { i, _ -> i != nsIdx }
                } else {
                    d.namespaces.mapIndexed { i, n -> if (i == nsIdx) n.copy(elements = nextElems) else n }
                }
                d.copy(namespaces = nextNamespaces)
            }
        }
    }

    fun docRequestDisplayLabel(docIdx: Int, docReq: DocRequestConfig): String {
        val known = if (docReq.docFormat == "dc+sd-jwt") {
            props.docTypeRepo.getDocumentTypeForJson(docReq.docType)
                ?: props.docTypeRepo.getDocumentTypeForMdoc(docReq.docType)
        } else {
            props.docTypeRepo.getDocumentTypeForMdoc(docReq.docType)
                ?: props.docTypeRepo.getDocumentTypeForJson(docReq.docType)
        }
        val shortName = known?.displayName
            ?: docReq.docType.substringAfterLast('.').substringAfterLast('/').takeIf { it.isNotBlank() }
            ?: "Document"
        return "#$docIdx $shortName"
    }

    fun formatUseCasesSummary(): String {
        val currentUseCases = config.useCases
        if (currentUseCases.isEmpty()) return "Default mandatory request (all DocRequests)"
        val required = mutableListOf<String>()
        val optional = mutableListOf<String>()
        currentUseCases.forEach { uc ->
            val optStrings = uc.documentSets.mapNotNull { ds ->
                val docLabels = ds.docRequestIds.filter { it in config.docRequests.indices }
                    .map { dIdx -> docRequestDisplayLabel(dIdx, config.docRequests[dIdx]) }
                when (docLabels.size) {
                    0 -> null
                    1 -> docLabels.first()
                    else -> "(${docLabels.joinToString(" AND ")})"
                }
            }
            if (optStrings.isNotEmpty()) {
                val baseExpr = if (optStrings.size == 1) optStrings.first() else "(${optStrings.joinToString(" OR ")})"
                val hintLabels = uc.purposeHints
                    .filter { it.namespace.isNotBlank() }
                    .map { h -> describePurposeHint(h.namespace, h.code) }
                val expr = if (hintLabels.isNotEmpty()) {
                    "$baseExpr [purpose: ${hintLabels.joinToString(", ")}]"
                } else {
                    baseExpr
                }
                if (uc.mandatory) required += expr else optional += expr
            }
        }
        val parts = mutableListOf<String>()
        if (required.isNotEmpty()) parts += "Required: ${required.joinToString(" + ")}"
        if (optional.isNotEmpty()) parts += "Optional: ${optional.joinToString(" + ")}"
        return if (parts.isEmpty()) "No valid DocumentSet options selected" else parts.joinToString("  •  ")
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
                    if (!isRawMode) {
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
                                val newDoc = DocRequestConfig(
                                    docType = "",
                                    namespaces = emptyList(),
                                )
                                val updatedDocs = config.docRequests + newDoc
                                val updatedUseCases = if (config.useCases.isEmpty()) {
                                    listOf(
                                        UseCaseConfig(
                                            mandatory = true,
                                            documentSets = listOf(DocumentSetConfig(updatedDocs.indices.toList())),
                                        )
                                    )
                                } else {
                                    config.useCases
                                }
                                props.onChangeConfig(config.copy(docRequests = updatedDocs, useCases = updatedUseCases))
                            }
                            +"+ Add DocRequest"
                        }
                    }

                    if (props.onImportDeviceRequest != null) {
                        button {
                            css {
                                padding = Padding(7.px, 14.px)
                                borderRadius = 8.px
                                border = Border(
                                    1.px,
                                    LineStyle.solid,
                                    Color(if (showImportPanel) VerifierColors.EMERALD_400 else VerifierColors.SLATE_600),
                                )
                                background = Color(if (showImportPanel) "#064e3b" else VerifierColors.SLATE_800)
                                color = Color(if (showImportPanel) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300)
                                fontWeight = FontWeight.bold
                                fontSize = 12.px
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                showImportPanel = !showImportPanel
                                importError = ""
                            }
                            +if (showImportPanel) "Hide Import ▲" else "📥 Import DeviceRequest"
                        }
                    }

                    button {
                        css {
                            padding = Padding(7.px, 14.px)
                            borderRadius = 8.px
                            border = Border(
                                1.px,
                                LineStyle.solid,
                                Color(if (isRawMode) VerifierColors.AMBER_500 else VerifierColors.SLATE_600),
                            )
                            background = Color(if (isRawMode) "#451a03" else VerifierColors.SLATE_800)
                            color = Color(if (isRawMode) VerifierColors.AMBER_400 else VerifierColors.SLATE_300)
                            fontWeight = FontWeight.bold
                            fontSize = 12.px
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            if (!isRawMode) {
                                mainScope.launch {
                                    val initialCdn = props.previewDeviceRequest?.let { previewItem ->
                                        Cdn.encode(
                                            stripReaderAuthFromDeviceRequestDataItem(previewItem),
                                            CdnGeneratorOptions.Pretty,
                                        )
                                    } ?: buildUnsignedDeviceRequestFallbackCdn(config, props.longfellowCircuits)
                                    rawCdnText = initialCdn
                                    showImportPanel = false
                                    importError = ""
                                    props.onChangeConfig(config.copy(rawDeviceRequestCdnOverride = initialCdn))
                                }
                            } else {
                                try {
                                    val (_, parsedDevReq) = parseRawDeviceRequestCdn(rawCdnText)
                                    val converted = configFromDeviceRequest(
                                        devReq = parsedDevReq,
                                        titleOverride = config.title,
                                        docTypeRepo = props.docTypeRepo,
                                        defaultKeyRef = null,
                                    )
                                    val mergedDocs = converted.docRequests.mapIndexed { idx, dr ->
                                        val priorEnc = config.docRequests.getOrNull(idx)?.encryption
                                        val parsedPubKey = parsedDevReq.docRequests.getOrNull(idx)
                                            ?.docRequestInfo?.docResponseEncryption?.recipientPublicKey
                                        val matchingPriorKey = priorEnc?.recipientPrivateKey
                                        if (
                                            dr.encryption.enabled &&
                                            matchingPriorKey != null &&
                                            parsedPubKey != null &&
                                            matchingPriorKey.publicKey == parsedPubKey
                                        ) {
                                            dr.copy(
                                                encryption = dr.encryption.copy(
                                                    mode = "ephemeral",
                                                    recipientPrivateKey = matchingPriorKey,
                                                )
                                            )
                                        } else {
                                            dr
                                        }
                                    }
                                    props.onChangeConfig(
                                        converted.copy(
                                            docRequests = mergedDocs,
                                            readerAuthAllKeyRefs = config.readerAuthAllKeyRefs,
                                            rawDeviceRequestCdnOverride = null,
                                        )
                                    )
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Error) {
                                    throw e
                                } catch (_: Throwable) {
                                    props.onChangeConfig(config.copy(rawDeviceRequestCdnOverride = null))
                                }
                            }
                        }
                        +if (isRawMode) "Switch to Visual Builder" else "Edit Raw DeviceRequest CDN"
                    }
                }
            }

            if (showImportPanel && props.onImportDeviceRequest != null) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 10.px
                        padding = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 8.px
                    }
                    span {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                        +"Import DeviceRequest (CBOR Hex, Base64/Base64url, W3C JSON, CDN, or CBOR file)"
                    }
                    textarea {
                        css {
                            width = 100.pct
                            height = 70.px
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            borderRadius = 6.px
                            color = Color(VerifierColors.SLATE_100)
                            fontFamily = FontFamily.monospace
                            fontSize = 11.px
                            padding = 8.px
                            resize = Resize.vertical
                        }
                        placeholder = "Paste CBOR hex, base64/base64url, W3C JSON, or CDN..."
                        value = importText
                        onChange = { ev ->
                            importText = ev.target.value
                            importError = ""
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                        button {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 6.px
                                border = None.none
                                background = Color(VerifierColors.BLUE_600)
                                color = Color("#ffffff")
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                try {
                                    props.onImportDeviceRequest?.invoke(importText)
                                    importText = ""
                                    importError = ""
                                    showImportPanel = false
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Error) {
                                    throw e
                                } catch (e: Throwable) {
                                    importError = e.message ?: "Failed to parse DeviceRequest"
                                }
                            }
                            +"Import Request"
                        }
                        label {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_900)
                                color = Color(VerifierColors.SLATE_300)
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
                                            importError = "Request file exceeds maximum allowed size (512 KiB)"
                                        } else {
                                            val reader = FileReader()
                                            reader.asDynamic().onload = {
                                                try {
                                                    val buf = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                                                    val bytes = Int8Array(buf).toByteArray()
                                                    val txt = bytes.decodeToString()
                                                    val isPrintableAscii = txt.isNotBlank() && txt.all {
                                                        it in '\u0020'..'\u007E' || it == '\n' || it == '\r' || it == '\t'
                                                    }
                                                    val raw = if (isPrintableAscii) txt else ByteString(bytes).toHex()
                                                    props.onImportDeviceRequest?.invoke(raw)
                                                    importText = ""
                                                    importError = ""
                                                    showImportPanel = false
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Error) {
                                                    throw e
                                                } catch (e: Throwable) {
                                                    importError = e.message ?: "Failed to parse uploaded file"
                                                }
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
                    if (importError.isNotEmpty()) {
                        span {
                            css { fontSize = 11.px; color = Color(VerifierColors.RED_400) }
                            +importError
                        }
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"Request Name:" }
                input {
                    css {
                        flexGrow = number(1.0)
                        minWidth = 0.px
                        maxWidth = 100.pct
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

        if (isRawMode) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                    borderRadius = 12.px
                    padding = 14.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 10.px
                }
                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 8.px
                    }
                    span {
                        css {
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            color = Color(VerifierColors.AMBER_400)
                        }
                        +"Raw DeviceRequest CDN Override"
                    }
                    div {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            gap = 8.px
                            flexWrap = FlexWrap.wrap
                        }
                        span {
                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                            +"Validated live via Cdn.parse + DeviceRequest.fromDataItem"
                        }
                        button {
                            css {
                                padding = Padding(4.px, 10.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                try {
                                    val (parsedMap, _) = parseRawDeviceRequestCdn(rawCdnText)
                                    val formatted = Cdn.encode(parsedMap, CdnGeneratorOptions.Pretty)
                                    rawCdnText = formatted
                                    props.onChangeConfig(config.copy(rawDeviceRequestCdnOverride = formatted))
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Error) {
                                    throw e
                                } catch (_: Throwable) {
                                }
                            }
                            +"Format CDN"
                        }
                    }
                }
                div {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +when {
                        rawHasExplicitReaderAuthAll ->
                            "Explicit `readerAuthAll` in CDN is sent as-is (above Reader Authentication keys do not re-sign)."
                        config.readerAuthAllKeyRefs.isNotEmpty() ->
                            "Reader Authentication above automatically signs `readerAuthAll` on build/invoke."
                        else ->
                            "No `readerAuthAll` keys selected — DeviceRequest CDN is encoded verbatim (unsigned or custom `readerAuth`)."
                    }
                }
                textarea {
                    title = "Raw DeviceRequest CDN"
                    value = rawCdnText
                    onChange = { ev ->
                        val v = ev.target.value
                        rawCdnText = v
                        props.onChangeConfig(config.copy(rawDeviceRequestCdnOverride = v))
                    }
                    css {
                        width = 100.pct
                        minHeight = 320.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 10.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 12.px
                        resize = Resize.vertical
                    }
                }
                if (rawCdnError.isNotEmpty()) {
                    div {
                        css { fontSize = 12.px; color = Color("#fca5a5") }
                        +"DeviceRequest CDN error: $rawCdnError"
                    }
                }
            }
            return@div
        }

        // Document Request Cards
        if (config.docRequests.isEmpty()) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.dashed, Color(VerifierColors.SLATE_700))
                    borderRadius = 12.px
                    padding = 16.px
                    color = Color(VerifierColors.SLATE_400)
                    fontSize = 12.px
                }
                +(
                    "No DocRequests configured yet. Click \"+ Add DocRequest\" above to add a document request, " +
                        "or click \"Edit Raw DeviceRequest CDN\" to write one directly."
                    )
            }
        }
        config.docRequests.forEachIndexed { docIdx, docReq ->
            val knownDocType = if (docReq.docFormat == "dc+sd-jwt") {
                props.docTypeRepo.getDocumentTypeForJson(docReq.docType)
                    ?: props.docTypeRepo.getDocumentTypeForMdoc(docReq.docType)
            } else {
                props.docTypeRepo.getDocumentTypeForMdoc(docReq.docType)
                    ?: props.docTypeRepo.getDocumentTypeForJson(docReq.docType)
            }
            val currentIssuerAkis = parseIssuerIdentifiersHexForDisplay(docReq.issuerIdentifiersHex)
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
                        if (currentIssuerAkis.isNotEmpty()) {
                            span {
                                css { background = Color("#064e3b"); color = Color(VerifierColors.EMERALD_400); padding = Padding(3.px, 8.px); borderRadius = 6.px; fontSize = 11.px; fontWeight = FontWeight.bold }
                                +"🛡 Issuers (${currentIssuerAkis.size})"
                            }
                        }
                    }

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
                            val removedId = docReq.id
                            expandedIssuerIds = expandedIssuerIds - removedId
                            expandedCertExtractors = expandedCertExtractors - removedId
                            expandedAdvancedTab = expandedAdvancedTab - removedId
                            newNamespaceInputs = newNamespaceInputs - removedId
                            newSdJwtPathInputs = newSdJwtPathInputs - removedId
                            akiFormatInputs = akiFormatInputs - removedId
                            customAkiInputs = customAkiInputs - removedId
                            akiCertPaste = akiCertPaste - removedId
                            akiError = akiError - removedId
                            val nextDocs = config.docRequests.filterIndexed { i, _ -> i != docIdx }
                            val remappedUseCases = config.useCases.mapNotNull { uc ->
                                val nextSets = uc.documentSets.mapNotNull { ds ->
                                    val mapped = ds.docRequestIds.mapNotNull { id ->
                                        when {
                                            id == docIdx -> null
                                            id > docIdx -> id - 1
                                            else -> id
                                        }
                                    }
                                    mapped.takeIf { it.isNotEmpty() }?.let { ds.copy(docRequestIds = it) }
                                }
                                nextSets.takeIf { it.isNotEmpty() }?.let { uc.copy(documentSets = it) }
                            }
                            props.onChangeConfig(config.copy(docRequests = nextDocs, useCases = remappedUseCases))
                        }
                        +"Remove DocRequest"
                    }
                }

                // Synced DocType / VCT Selector + Manual Input + DocFormat Row
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "2fr 1fr".unsafeCast<GridTemplateColumns>()
                        gap = 10.px
                        onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                            gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                        }
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px; minWidth = 0.px }
                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"DocType / VCT" }
                        val selectedDropdownVal = when {
                            docReq.docFormat == "dc+sd-jwt" &&
                                knownDocType?.jsonDocumentType?.vct == docReq.docType -> "vct:${docReq.docType}"
                            docReq.docFormat != "dc+sd-jwt" &&
                                knownDocType?.mdocDocumentType?.docType == docReq.docType -> "mdoc:${docReq.docType}"
                            else -> ""
                        }
                        select {
                            title = "Select known DocumentType or VCT"
                            css {
                                width = 100.pct
                                maxWidth = 100.pct
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 12.px
                                padding = Padding(6.px, 10.px)
                            }
                            value = selectedDropdownVal
                            onChange = { ev ->
                                val picked = ev.target.value
                                if (picked.startsWith("mdoc:")) {
                                    val targetDocType = picked.removePrefix("mdoc:")
                                    val dt = props.docTypeRepo.documentTypes.find {
                                        it.mdocDocumentType?.docType == targetDocType
                                    }
                                    dt?.mdocDocumentType?.let { mdocDt ->
                                        val firstNs = mdocDt.namespaces.values.firstOrNull()
                                        val sampleElems = firstNs?.dataElements?.keys?.take(3)
                                            ?.map { DataElementConfig(it, false) } ?: emptyList()
                                        updateDoc(docIdx) { d ->
                                            d.copy(
                                                docType = mdocDt.docType,
                                                docFormat = if (d.docFormat == "dc+sd-jwt") "" else d.docFormat,
                                                namespaces = if (firstNs != null) {
                                                    listOf(NamespaceConfig(firstNs.namespace, sampleElems))
                                                } else {
                                                    emptyList()
                                                },
                                                dataElementIdentifierMapping = emptyList(),
                                            )
                                        }
                                    }
                                } else if (picked.startsWith("vct:")) {
                                    val targetVct = picked.removePrefix("vct:")
                                    val dt = props.docTypeRepo.documentTypes.find {
                                        it.jsonDocumentType?.vct == targetVct
                                    }
                                    dt?.jsonDocumentType?.let { jsonDt ->
                                        val seedPaths = collectJsonClaimPaths(jsonDt.claims.values).take(3)
                                        updateDoc(docIdx) { d ->
                                            var nextDoc = d.copy(
                                                docType = jsonDt.vct,
                                                docFormat = "dc+sd-jwt",
                                                namespaces = emptyList(),
                                                dataElementIdentifierMapping = emptyList(),
                                            )
                                            seedPaths.forEach { p -> nextDoc = addSdJwtClaimPathToDoc(nextDoc, p) }
                                            nextDoc
                                        }
                                    }
                                }
                            }
                            option { value = ""; +"Custom / Pick a known DocumentType..." }
                            for (dt in props.docTypeRepo.documentTypes) {
                                dt.mdocDocumentType?.let { m ->
                                    option {
                                        key = "opt-mdoc-${m.docType}"
                                        value = "mdoc:${m.docType}"
                                        +"${dt.displayName} (mdoc: ${m.docType})"
                                    }
                                }
                                dt.jsonDocumentType?.let { j ->
                                    option {
                                        key = "opt-vct-${j.vct}"
                                        value = "vct:${j.vct}"
                                        +"${dt.displayName} (vct: ${j.vct})"
                                    }
                                }
                            }
                        }
                        input {
                            title = "DocType or VCT identifier"
                            placeholder = "Select above or enter DocType / VCT..."
                            css {
                                width = 100.pct
                                maxWidth = 100.pct
                                minWidth = 0.px
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                color = Color(VerifierColors.SLATE_100)
                                fontFamily = FontFamily.monospace
                                fontSize = 12.px
                                padding = Padding(6.px, 10.px)
                            }
                            value = docReq.docType
                            onChange = { ev -> updateDoc(docIdx) { it.copy(docType = ev.target.value) } }
                        }
                    }

                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px; minWidth = 0.px }
                        label { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"docFormat (Optional)" }
                        select {
                            css {
                                width = 100.pct
                                maxWidth = 100.pct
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

                // Per-DocRequest ReaderAuth Selector (optional; independent of ReaderAuthAll)
                div {
                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    label { css { fontSize = 12.px; color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }; +"Per-DocRequest readerAuth (Optional):" }
                    select {
                        css {
                            flexGrow = number(1.0)
                            minWidth = 0.px
                            maxWidth = 100.pct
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
                            option { key = "doc-auth-$ref"; value = ref; +labelText }
                        }
                    }
                }

                // Requested Claims (ISO mdoc Namespaces & Elements, OR SD-JWT JSON Claim Paths)
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                    if (docReq.docFormat == "dc+sd-jwt") {
                        h4 { css { margin = 0.px; fontSize = 13.px; color = Color(VerifierColors.SLATE_300) }; +"Requested SD-JWT Claims" }
                        val jsonDt = knownDocType?.jsonDocumentType
                        if (jsonDt != null) {
                            val allPaths = collectJsonClaimPaths(jsonDt.claims.values)
                            val selectedPathCount = allPaths.count { p -> isSdJwtPathSelected(docReq, p) }
                            div {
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
                                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                    span {
                                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                                        +"Known Claims ($selectedPathCount / ${allPaths.size} selected — click to toggle)"
                                    }
                                    div {
                                        css { display = Display.flex; gap = 6.px }
                                        button {
                                            css { padding = Padding(2.px, 7.px); borderRadius = 5.px; border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); background = Color(VerifierColors.SLATE_900); color = Color(VerifierColors.SKY_400); fontSize = 10.px; cursor = Cursor.pointer }
                                            onClick = {
                                                updateDoc(docIdx) { d ->
                                                    var nextDoc = d
                                                    allPaths.forEach { p -> nextDoc = addSdJwtClaimPathToDoc(nextDoc, p) }
                                                    nextDoc
                                                }
                                            }
                                            +"Select All"
                                        }
                                        if (selectedPathCount > 0) {
                                            button {
                                                css { padding = Padding(2.px, 7.px); borderRadius = 5.px; border = Border(1.px, LineStyle.solid, Color("#7f1d1d")); background = Color("#450a0a"); color = Color("#fca5a5"); fontSize = 10.px; cursor = Cursor.pointer }
                                                onClick = {
                                                    updateDoc(docIdx) { d ->
                                                        var nextDoc = d
                                                        allPaths.forEach { p -> nextDoc = removeSdJwtClaimPathFromDoc(nextDoc, p) }
                                                        nextDoc
                                                    }
                                                }
                                                +"Clear"
                                            }
                                        }
                                    }
                                }
                                div {
                                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                    allPaths.forEach { path ->
                                        val labelText = path.joinToString(".")
                                        val selected = isSdJwtPathSelected(docReq, path)
                                        val desc = jsonDt.claims[path.first()]?.let { attr ->
                                            if (path.size == 2) {
                                                attr.embeddedAttributes.find { it.identifier == path[1] }?.displayName ?: labelText
                                            } else {
                                                attr.displayName
                                            }
                                        } ?: labelText
                                        button {
                                            key = "sdjwt-chip-$labelText"
                                            title = "$desc ($labelText)"
                                            css {
                                                padding = Padding(3.px, 8.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(if (selected) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                                                background = Color(if (selected) "#0c4a6e" else VerifierColors.SLATE_950)
                                                color = Color(if (selected) "#e0f2fe" else VerifierColors.SLATE_300)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { toggleSdJwtClaim(docIdx, path) }
                                            +if (selected) "✓ $labelText" else labelText
                                        }
                                    }
                                }
                            }
                        }

                        // Selected SD-JWT elements in "_" namespace (Retain + remove + custom path input)
                        val underscoreNs = docReq.namespaces.find { it.name == "_" }
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 8.px
                                padding = 12.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 8.px
                            }
                            if (underscoreNs != null && underscoreNs.elements.isNotEmpty()) {
                                div {
                                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                    underscoreNs.elements.forEachIndexed { elIdx, elem ->
                                        val mappedPath = docReq.dataElementIdentifierMapping
                                            .firstOrNull { it.dataElementName == elem.name }
                                            ?.let { parseMappingPath(it.jsonPathText) }
                                        val displayPath = mappedPath?.joinToString(".") ?: elem.name
                                        div {
                                            key = "sdjwt-sel-${elem.name}-$elIdx"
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
                                            span {
                                                title = "ISO elementId in '_': ${elem.name}"
                                                css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100) }
                                                +displayPath
                                            }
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
                                                            namespaces = d.namespaces.map { n ->
                                                                if (n.name == "_") {
                                                                    n.copy(
                                                                        elements = n.elements.mapIndexed { j, e ->
                                                                            if (j == elIdx) e.copy(intentToRetain = !e.intentToRetain) else e
                                                                        }
                                                                    )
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
                                                        val nextNs = d.namespaces.mapNotNull { n ->
                                                            if (n.name == "_") {
                                                                val kept = n.elements.filterIndexed { j, _ -> j != elIdx }
                                                                if (kept.isEmpty()) null else n.copy(elements = kept)
                                                            } else {
                                                                n
                                                            }
                                                        }
                                                        val stillPresent = nextNs.find { it.name == "_" }
                                                            ?.elements?.any { it.name == elem.name } == true
                                                        val nextMappings = if (stillPresent) {
                                                            d.dataElementIdentifierMapping
                                                        } else {
                                                            d.dataElementIdentifierMapping.filterNot { it.dataElementName == elem.name }
                                                        }
                                                        d.copy(namespaces = nextNs, dataElementIdentifierMapping = nextMappings)
                                                    }
                                                }
                                                +"×"
                                            }
                                        }
                                    }
                                }
                            } else {
                                span {
                                    css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                                    +"No SD-JWT claims selected yet."
                                }
                            }
                            div {
                                css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                input {
                                    css {
                                        flexGrow = number(1.0)
                                        minWidth = 0.px
                                        maxWidth = 100.pct
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        color = Color(VerifierColors.SLATE_100)
                                        fontFamily = FontFamily.monospace
                                        fontSize = 12.px
                                        padding = Padding(4.px, 8.px)
                                    }
                                    placeholder = "Custom JSON claim path (dot-separated, e.g. address.locality)..."
                                    value = newSdJwtPathInputs[docReq.id] ?: ""
                                    onChange = { ev -> newSdJwtPathInputs = newSdJwtPathInputs + (docReq.id to ev.target.value) }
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
                                        val segs = (newSdJwtPathInputs[docReq.id] ?: "")
                                            .split(".")
                                            .map { it.trim() }
                                            .filter { it.isNotEmpty() }
                                        if (segs.isNotEmpty()) {
                                            updateDoc(docIdx) { d -> addSdJwtClaimPathToDoc(d, segs) }
                                            newSdJwtPathInputs = newSdJwtPathInputs - docReq.id
                                        }
                                    }
                                    +"+ Add Claim"
                                }
                            }
                        }

                        // Preserve visibility of any non-"_" namespaces (e.g. transaction data namespace)
                        docReq.namespaces.forEachIndexed { nsIdx, ns ->
                            if (ns.name != "_") {
                                div {
                                    key = "other-ns-${docReq.id}-$nsIdx-${ns.name}"
                                    css {
                                        background = Color(VerifierColors.SLATE_800)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        borderRadius = 8.px
                                        padding = 10.px
                                        display = Display.flex
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        flexWrap = FlexWrap.wrap
                                        gap = 6.px
                                    }
                                    span {
                                        css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color(VerifierColors.SKY_400) }
                                        +"Additional namespace ${ns.name}: ${ns.elements.joinToString(", ") { it.name }}"
                                    }
                                    button {
                                        css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); cursor = Cursor.pointer; fontSize = 11.px }
                                        onClick = {
                                            updateDoc(docIdx) { d ->
                                                d.copy(namespaces = d.namespaces.filterIndexed { i, _ -> i != nsIdx })
                                            }
                                        }
                                        +"✕ Remove NS"
                                    }
                                }
                            }
                        }
                    } else {
                        h4 { css { margin = 0.px; fontSize = 13.px; color = Color(VerifierColors.SLATE_300) }; +"Requested Namespaces & Data Elements" }

                        val mdocDt = knownDocType?.mdocDocumentType
                        if (mdocDt != null) {
                            val knownNsEntries = buildList {
                                mdocDt.namespaces.values.forEach { ns ->
                                    add(
                                        ns.namespace to ns.dataElements.values.map { de ->
                                            val tip = if (de.attribute.description.isNotBlank()) {
                                                "${de.attribute.displayName}: ${de.attribute.description}"
                                            } else {
                                                de.attribute.displayName
                                            }
                                            de.attribute.identifier to tip
                                        }
                                    )
                                }
                                if (mdocDt.supportsPortraitImageEquivalence != null) {
                                    add(
                                        ISO_23220_5_CHV_1_NAMESPACE to listOf(
                                            ISO_23220_5_CHV_1_DATA_ELEMENT to
                                                "ISO/IEC 23220-5 Portrait Image Equivalence ($ISO_23220_5_CHV_1_NAMESPACE)"
                                        )
                                    )
                                }
                            }
                            if (knownNsEntries.isNotEmpty()) {
                                div {
                                    css {
                                        background = Color(VerifierColors.SLATE_800)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        borderRadius = 8.px
                                        padding = 12.px
                                        display = Display.flex
                                        flexDirection = FlexDirection.column
                                        gap = 10.px
                                    }
                                    span {
                                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                                        +"Known Claims (click to toggle)"
                                    }
                                    knownNsEntries.forEach { (knownNsName, elemPairs) ->
                                        val selectedInNs = docReq.namespaces.find { it.name == knownNsName }
                                            ?.elements?.map { it.name }?.toSet() ?: emptySet()
                                        val selectedCount = elemPairs.count { (id, _) -> id in selectedInNs }
                                        div {
                                            key = "known-ns-${docReq.id}-$knownNsName"
                                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                            div {
                                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                                                span {
                                                    css { fontFamily = FontFamily.monospace; fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                                                    +"$knownNsName ($selectedCount / ${elemPairs.size})"
                                                }
                                                div {
                                                    css { display = Display.flex; gap = 6.px }
                                                    button {
                                                        css { padding = Padding(2.px, 7.px); borderRadius = 5.px; border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); background = Color(VerifierColors.SLATE_900); color = Color(VerifierColors.SKY_400); fontSize = 10.px; cursor = Cursor.pointer }
                                                        onClick = {
                                                            updateDoc(docIdx) { d ->
                                                                val existingNsIdx = d.namespaces.indexOfFirst { it.name == knownNsName }
                                                                if (existingNsIdx < 0) {
                                                                    val allNew = elemPairs.map { (id, _) -> DataElementConfig(id, false) }
                                                                    d.copy(namespaces = d.namespaces + NamespaceConfig(knownNsName, allNew))
                                                                } else {
                                                                    val cur = d.namespaces[existingNsIdx]
                                                                    val curNames = cur.elements.map { it.name }.toSet()
                                                                    val toAdd = elemPairs.map { it.first }
                                                                        .filter { it !in curNames }
                                                                        .map { DataElementConfig(it, false) }
                                                                    d.copy(
                                                                        namespaces = d.namespaces.mapIndexed { i, n ->
                                                                            if (i == existingNsIdx) n.copy(elements = n.elements + toAdd) else n
                                                                        }
                                                                    )
                                                                }
                                                            }
                                                        }
                                                        +"Select All"
                                                    }
                                                    if (selectedCount > 0) {
                                                        button {
                                                            css { padding = Padding(2.px, 7.px); borderRadius = 5.px; border = Border(1.px, LineStyle.solid, Color("#7f1d1d")); background = Color("#450a0a"); color = Color("#fca5a5"); fontSize = 10.px; cursor = Cursor.pointer }
                                                            onClick = {
                                                                val knownIds = elemPairs.map { it.first }.toSet()
                                                                updateDoc(docIdx) { d ->
                                                                    val nextNs = d.namespaces.mapNotNull { n ->
                                                                        if (n.name == knownNsName) {
                                                                            val kept = n.elements.filterNot { it.name in knownIds }
                                                                            if (kept.isEmpty()) null else n.copy(elements = kept)
                                                                        } else {
                                                                            n
                                                                        }
                                                                    }
                                                                    d.copy(namespaces = nextNs)
                                                                }
                                                            }
                                                            +"Clear"
                                                        }
                                                    }
                                                }
                                            }
                                            div {
                                                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                                elemPairs.forEach { (elemId, tip) ->
                                                    val selected = elemId in selectedInNs
                                                    button {
                                                        key = "$knownNsName.$elemId"
                                                        title = tip
                                                        css {
                                                            padding = Padding(3.px, 8.px)
                                                            borderRadius = 6.px
                                                            border = Border(1.px, LineStyle.solid, Color(if (selected) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                                                            background = Color(if (selected) "#0c4a6e" else VerifierColors.SLATE_950)
                                                            color = Color(if (selected) "#e0f2fe" else VerifierColors.SLATE_300)
                                                            fontSize = 11.px
                                                            cursor = Cursor.pointer
                                                        }
                                                        onClick = { toggleMdocElement(docIdx, knownNsName, elemId) }
                                                        +if (selected) "✓ $elemId" else elemId
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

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
                                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                    input {
                                        css {
                                            flexGrow = number(1.0)
                                            minWidth = 0.px
                                            maxWidth = 100.pct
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

                                // Add Custom Element Row + Fallback Dropdown for Unselected Known Elements
                                div {
                                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                                    if (remainingSuggestions.isNotEmpty() && mdocDt == null) {
                                        select {
                                            css {
                                                maxWidth = 100.pct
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
                                            minWidth = 0.px
                                            maxWidth = 100.pct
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

                        // Add Custom Namespace Row
                        div {
                            css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                            input {
                                css {
                                    flexGrow = number(1.0)
                                    minWidth = 0.px
                                    maxWidth = 100.pct
                                    background = Color(VerifierColors.SLATE_800)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    borderRadius = 6.px
                                    color = Color(VerifierColors.SLATE_100)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 12.px
                                    padding = Padding(5.px, 8.px)
                                }
                                placeholder = "Add custom namespace (e.g. org.iso.18013.5.1.aamva)..."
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

                // Promoted Issuer Identifiers Picker (Active Trusted Issuers, Hex/B64url AKI, X.509 Cert SKI)
                renderIssuerIdentifiersSection(
                    title = "Issuer Identifiers (issuerIdentifiers)",
                    helpText = "Restricts matching credentials to issuer CA chains containing at least one matching " +
                        "Authority/Subject Key Identifier (ISO/IEC 18013-5 Second Edition DocRequestInfo.issuerIdentifiers).",
                    wireFormat = "hex",
                    selectedAkis = currentIssuerAkis,
                    targetDocType = docReq.docType,
                    trustedAuthorityOptions = props.trustedAuthorityOptions,
                    expanded = docReq.id in expandedIssuerIds,
                    onToggleExpanded = {
                        expandedIssuerIds = if (docReq.id in expandedIssuerIds) {
                            expandedIssuerIds - docReq.id
                        } else {
                            expandedIssuerIds + docReq.id
                        }
                    },
                    inputFormat = akiFormatInputs[docReq.id] ?: "hex",
                    onChangeInputFormat = { fmt -> akiFormatInputs = akiFormatInputs + (docReq.id to fmt) },
                    customAkiInput = customAkiInputs[docReq.id] ?: "",
                    onChangeCustomAkiInput = { v -> customAkiInputs = customAkiInputs + (docReq.id to v) },
                    certPasteInput = akiCertPaste[docReq.id] ?: "",
                    onChangeCertPasteInput = { v -> akiCertPaste = akiCertPaste + (docReq.id to v) },
                    showCertExtractor = docReq.id in expandedCertExtractors,
                    onToggleCertExtractor = {
                        expandedCertExtractors = if (docReq.id in expandedCertExtractors) {
                            expandedCertExtractors - docReq.id
                        } else {
                            expandedCertExtractors + docReq.id
                        }
                    },
                    errorText = akiError[docReq.id],
                    onChangeError = { err ->
                        akiError = if (err == null) akiError - docReq.id else akiError + (docReq.id to err)
                    },
                    onChangeSelectedAkis = { nextAkis ->
                        updateDoc(docIdx) { it.copy(issuerIdentifiersHex = nextAkis.joinToString("\n")) }
                    },
                    onOpenTrustedIssuers = props.onOpenTrustedIssuers,
                )

                // DocRequestInfo Feature Tabs Bar (Encrypted Docs, Tx Data, ZKP, Constraints/Alternatives)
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
                            (if (docReq.uniqueDocSetRequired != "default") 1 else 0) +
                            (if (docReq.maximumResponseSize.isNotBlank()) 1 else 0) +
                            (if (docReq.nonKeyBoundSupported != "default") 1 else 0)
                        val advTabs = listOf(
                            "encryption" to "🔒 Encrypted Docs" + if (docReq.encryption.enabled) " (ON)" else "",
                            "tx" to "💳 Transaction Data" + if (docReq.transactionData.isNotEmpty()) " (${docReq.transactionData.size})" else "",
                            "zkp" to "🛡 ZKP" + if (docReq.zkEnabled) " (ON)" else "",
                            "constraints" to "⚖ Constraints & Alternatives" + if (constraintCount > 0) " ($constraintCount)" else "",
                        )
                        for ((tabKey, tabLabel) in advTabs) {
                            val isActive = activeAdvTab == tabKey
                            button {
                                key = "adv-tab-$tabKey"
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
                                                    val targetCurve = encryptionCurveFromName(docReq.encryption.ephemeralCurve)
                                                    val key = Crypto.createEcPrivateKey(targetCurve)
                                                    val defaultNonce = ByteString(Crypto.secureRandom.nextBytes(16)).toHex()
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(
                                                            encryption = d.encryption.copy(
                                                                enabled = true,
                                                                recipientPrivateKey = key,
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

                                if (docReq.encryption.enabled) {
                                    p {
                                        css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                                        +"Uses HPKE (P-256/SHA-256/AES-128-GCM, P-384/SHA-384/AES-256-GCM, or P-521/SHA-512/AES-256-GCM) per ISO/IEC 18013-5 Second Edition."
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
                                                        val targetCurve = encryptionCurveFromName(docReq.encryption.ephemeralCurve)
                                                        val fresh = Crypto.createEcPrivateKey(targetCurve)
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
                                            +"Auto Ephemeral Key (Auto-Decrypt)"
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
                                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px; background = Color(VerifierColors.SLATE_900); padding = 10.px; borderRadius = 6.px }
                                            div {
                                                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px }
                                                span {
                                                    css { fontSize = 12.px; color = Color(VerifierColors.EMERALD_400) }
                                                    +"${encryptionCurveFromName(docReq.encryption.ephemeralCurve).jwkName} Receiver Key Ready: ${docReq.encryption.recipientPrivateKey != null}"
                                                }
                                                select {
                                                    css {
                                                        background = Color(VerifierColors.SLATE_800)
                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                        borderRadius = 6.px
                                                        color = Color(VerifierColors.SLATE_100)
                                                        fontSize = 11.px
                                                        padding = Padding(4.px, 8.px)
                                                    }
                                                    value = docReq.encryption.ephemeralCurve
                                                    onChange = { ev ->
                                                        val pickedCurveName = ev.target.value
                                                        val targetCurve = encryptionCurveFromName(pickedCurveName)
                                                        mainScope.launch {
                                                            val fresh = Crypto.createEcPrivateKey(targetCurve)
                                                            updateDoc(docIdx) { d ->
                                                                d.copy(
                                                                    encryption = d.encryption.copy(
                                                                        ephemeralCurve = pickedCurveName,
                                                                        recipientPrivateKey = fresh,
                                                                    )
                                                                )
                                                            }
                                                        }
                                                    }
                                                    option { value = EcCurve.P256.name; +"P-256 (AES-128-GCM)" }
                                                    option { value = EcCurve.P384.name; +"P-384 (AES-256-GCM)" }
                                                    option { value = EcCurve.P521.name; +"P-521 (AES-256-GCM)" }
                                                }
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
                                                        val targetCurve = encryptionCurveFromName(docReq.encryption.ephemeralCurve)
                                                        val fresh = Crypto.createEcPrivateKey(targetCurve)
                                                        updateDoc(docIdx) { d ->
                                                            d.copy(encryption = d.encryption.copy(recipientPrivateKey = fresh))
                                                        }
                                                    }
                                                }
                                                +"🔄 Regenerate Keypair"
                                            }
                                        }
                                        label {
                                            css {
                                                display = Display.flex
                                                alignItems = AlignItems.center
                                                gap = 6.px
                                                fontSize = 11.px
                                                color = Color(VerifierColors.SLATE_300)
                                                cursor = Cursor.pointer
                                            }
                                            input {
                                                type = "checkbox".unsafeCast<InputType>()
                                                checked = docReq.encryption.ephemeralAttachSelfSignedCert
                                                onChange = { ev ->
                                                    val checked = ev.target.checked
                                                    updateDoc(docIdx) { d ->
                                                        d.copy(
                                                            encryption = d.encryption.copy(
                                                                ephemeralAttachSelfSignedCert = checked
                                                            )
                                                        )
                                                    }
                                                }
                                            }
                                            +"Attach self-signed recipient certificate (recipientCertificates)"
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
                                            placeholder = "Recipient EC P-256/P-384/P-521 Public Key (COSE Hex, JWK JSON, or PEM)..."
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
                                            placeholder = "Optional recipientCertificates X.509 PEM chain(s) (separate multiple chains with ---)..."
                                            value = docReq.encryption.customCertChainPem
                                            onChange = { ev ->
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(customCertChainPem = ev.target.value)) }
                                            }
                                        }
                                    }

                                    div {
                                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                        span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }; +"matchSameDocuments DocRequestId:" }
                                        input {
                                            css {
                                                width = 140.px
                                                maxWidth = 100.pct
                                                background = Color(VerifierColors.SLATE_900)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                borderRadius = 6.px
                                                color = Color(VerifierColors.SLATE_100)
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                padding = Padding(4.px, 8.px)
                                            }
                                            placeholder = "Optional index (e.g. 0)"
                                            value = docReq.encryption.matchSameDocuments
                                            onChange = { ev ->
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(matchSameDocuments = ev.target.value)) }
                                            }
                                        }
                                    }

                                    div {
                                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                        span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }; +"Encryption Nonce Hex:" }
                                        input {
                                            css {
                                                flexGrow = number(1.0)
                                                minWidth = 0.px
                                                maxWidth = 100.pct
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
                                                val nonce = ByteString(Crypto.secureRandom.nextBytes(16)).toHex()
                                                updateDoc(docIdx) { d -> d.copy(encryption = d.encryption.copy(nonceHex = nonce)) }
                                            }
                                            +"🎲 Nonce"
                                        }
                                    }

                                    renderOtherInfoEntriesEditor(
                                        title = "EncryptionParameters.otherInfo (RFU / Extension Map)",
                                        helperText = "Optional CBOR Diagnostic Notation (CDN) entries on docResponseEncryption " +
                                            "(cannot override recipientPublicKey, nonce, recipientCertificates, or matchSameDocuments).",
                                        entries = docReq.encryption.otherInfo,
                                        keyPlaceholder = "Extension key (e.g. x-policy)",
                                        valuePlaceholder = "CDN value (e.g. \"strict\" or 1)",
                                        onEntriesChanged = { nextOther ->
                                            updateDoc(docIdx) { d ->
                                                d.copy(encryption = d.encryption.copy(otherInfo = nextOther))
                                            }
                                        },
                                    )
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
                                                val txIdStr = "tx-${ByteString(Crypto.secureRandom.nextBytes(4)).toHex()}"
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

                                // Quick Add Text Acceptance Transaction
                                div {
                                    css { background = Color(VerifierColors.SLATE_900); padding = 10.px; borderRadius = 6.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }; +"+ Add Text Acceptance Transaction (org.multipaz.transaction.text_acceptance)" }
                                    input {
                                        css { width = 100.pct; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = Padding(4.px, 6.px); fontSize = 12.px }
                                        placeholder = "Summary (shown on consent prompt)"
                                        value = textAcceptanceSummaries[docReq.id] ?: DEFAULT_TEXT_ACCEPTANCE_SUMMARY
                                        onChange = { ev -> textAcceptanceSummaries = textAcceptanceSummaries + (docReq.id to ev.target.value) }
                                    }
                                    textarea {
                                        css { width = 100.pct; height = 80.px; background = Color(VerifierColors.SLATE_800); border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600)); color = Color(VerifierColors.SLATE_100); padding = 8.px; fontSize = 12.px; fontFamily = FontFamily.monospace }
                                        placeholder = "Full statement text"
                                        value = textAcceptanceTexts[docReq.id] ?: DEFAULT_TEXT_ACCEPTANCE_TEXT
                                        onChange = { ev -> textAcceptanceTexts = textAcceptanceTexts + (docReq.id to ev.target.value) }
                                    }
                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                        button {
                                            css { padding = Padding(5.px, 10.px); borderRadius = 6.px; border = None.none; background = Color(VerifierColors.AMBER_500); color = Color("#ffffff"); fontSize = 11.px; fontWeight = FontWeight.bold; cursor = Cursor.pointer }
                                            onClick = {
                                                val summary = textAcceptanceSummaries[docReq.id] ?: DEFAULT_TEXT_ACCEPTANCE_SUMMARY
                                                val text = textAcceptanceTexts[docReq.id] ?: DEFAULT_TEXT_ACCEPTANCE_TEXT
                                                try {
                                                    val item = buildTextAcceptanceTransactionCbor(summary = summary, text = text)
                                                    val newEntry = TransactionDataEntryConfig(
                                                        typeIdentifier = "org.multipaz.transaction.text_acceptance",
                                                        displayName = "Text acceptance",
                                                        cborHex = Cbor.encode(item).toHex(),
                                                        cdnText = Cdn.encode(item, CdnGeneratorOptions.Pretty),
                                                    )
                                                    validateTextAcceptanceTransactions(docReq.transactionData + newEntry)
                                                    updateDoc(docIdx) { d ->
                                                        val nextTx = d.transactionData + newEntry
                                                        d.copy(transactionData = nextTx, namespaces = syncTransactionNamespace(d.namespaces, nextTx))
                                                    }
                                                    txEditorErrors = txEditorErrors - docReq.id
                                                } catch (e: IllegalArgumentException) {
                                                    txEditorErrors = txEditorErrors + (docReq.id to "Invalid text acceptance payload: ${e.message ?: e}")
                                                }
                                            }
                                            +"+ Add Text Acceptance"
                                        }
                                    }
                                    txEditorErrors[docReq.id]?.let { err ->
                                        div {
                                            css { width = 100.pct; fontSize = 11.px; color = Color(VerifierColors.RED_400) }
                                            +err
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
                                                key = "zk-${spec.id}"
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
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                                    val requestedRefs = docReq.namespaces.flatMap { ns ->
                                        ns.elements.map { el -> ElementRefConfig(ns.name, el.name) }
                                    }.distinct()
                                    val knownAlternativeOptions = if (docReq.docFormat != "dc+sd-jwt") {
                                        knownDocType?.mdocDocumentType?.let { mdocDt ->
                                            buildList {
                                                mdocDt.namespaces.values.forEach { ns ->
                                                    ns.dataElements.keys.forEach { elemId ->
                                                        add(ElementRefConfig(ns.namespace, elemId))
                                                    }
                                                }
                                                if (mdocDt.supportsPortraitImageEquivalence != null) {
                                                    add(
                                                        ElementRefConfig(
                                                            ISO_23220_5_CHV_1_NAMESPACE,
                                                            ISO_23220_5_CHV_1_DATA_ELEMENT,
                                                        )
                                                    )
                                                }
                                            }
                                        } ?: emptyList()
                                    } else {
                                        emptyList()
                                    }
                                    fun updateAlt(
                                        altIdx: Int,
                                        transform: (AlternativeDataElementConfig) -> AlternativeDataElementConfig,
                                    ) {
                                        updateDoc(docIdx) { d ->
                                            d.copy(
                                                alternativeDataElements = d.alternativeDataElements.mapIndexed { i, a ->
                                                    if (i == altIdx) transform(a) else a
                                                }
                                            )
                                        }
                                    }

                                    div {
                                        css {
                                            display = Display.flex
                                            justifyContent = JustifyContent.spaceBetween
                                            alignItems = AlignItems.center
                                            flexWrap = FlexWrap.wrap
                                            gap = 6.px
                                        }
                                        div {
                                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                            label {
                                                css {
                                                    fontSize = 11.px
                                                    color = Color(VerifierColors.SLATE_400)
                                                    fontWeight = FontWeight.bold
                                                }
                                                +"alternativeDataElements"
                                            }
                                            span {
                                                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                                                +"Options are OR in preference order (first is most preferred); elements within an option are AND."
                                            }
                                        }
                                        button {
                                            css {
                                                padding = Padding(4.px, 10.px)
                                                borderRadius = 4.px
                                                border = None.none
                                                background = Color(VerifierColors.SLATE_700)
                                                color = Color(VerifierColors.SKY_400)
                                                fontSize = 11.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                val defaultReq = requestedRefs.firstOrNull { cand ->
                                                    docReq.alternativeDataElements.none { it.requestedElement == cand }
                                                } ?: requestedRefs.firstOrNull()
                                                    ?: ElementRefConfig("org.iso.18013.5.1", "age_over_18")
                                                val defaultOpt = if (
                                                    defaultReq == ElementRefConfig("org.iso.18013.5.1", "age_over_18")
                                                ) {
                                                    ElementRefConfig("org.iso.18013.5.1", "birth_date")
                                                } else {
                                                    ElementRefConfig(defaultReq.namespace.ifBlank { "org.iso.18013.5.1" }, "")
                                                }
                                                updateDoc(docIdx) { d ->
                                                    d.copy(
                                                        alternativeDataElements = d.alternativeDataElements +
                                                            AlternativeDataElementConfig(
                                                                requestedElement = defaultReq,
                                                                alternativeSets = listOf(listOf(defaultOpt)),
                                                            )
                                                    )
                                                }
                                            }
                                            +"+ Add Alternative Rule"
                                        }
                                    }

                                    docReq.alternativeDataElements.forEachIndexed { aIdx, alt ->
                                        div {
                                            key = "alt-$aIdx"
                                            css {
                                                background = Color(VerifierColors.SLATE_900)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                padding = 10.px
                                                borderRadius = 6.px
                                                display = Display.flex
                                                flexDirection = FlexDirection.column
                                                gap = 8.px
                                            }
                                            // Rule header: Replace requested element
                                            div {
                                                css {
                                                    display = Display.flex
                                                    gap = 6.px
                                                    alignItems = AlignItems.center
                                                    flexWrap = FlexWrap.wrap
                                                }
                                                span {
                                                    css {
                                                        fontSize = 11.px
                                                        color = Color(VerifierColors.SLATE_300)
                                                        fontWeight = FontWeight.bold
                                                    }
                                                    +"Replace:"
                                                }
                                                if (requestedRefs.isNotEmpty()) {
                                                    val matchedReqIdx = requestedRefs.indexOf(alt.requestedElement)
                                                    select {
                                                        title = "Pick requested element to replace"
                                                        value = if (matchedReqIdx >= 0) matchedReqIdx.toString() else ""
                                                        css {
                                                            background = Color(VerifierColors.SLATE_800)
                                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                            borderRadius = 4.px
                                                            color = Color(VerifierColors.SLATE_100)
                                                            padding = Padding(3.px, 6.px)
                                                            fontSize = 11.px
                                                        }
                                                        onChange = { ev ->
                                                            ev.target.value.toIntOrNull()?.let { rIdx ->
                                                                requestedRefs.getOrNull(rIdx)?.let { chosen ->
                                                                    updateAlt(aIdx) { it.copy(requestedElement = chosen) }
                                                                }
                                                            }
                                                        }
                                                        option { key = "req-pick-none"; value = ""; +"Custom..." }
                                                        requestedRefs.forEachIndexed { rIdx, ref ->
                                                            option {
                                                                key = "req-pick-$rIdx"
                                                                value = rIdx.toString()
                                                                +"${ref.namespace}/${ref.elementIdentifier}"
                                                            }
                                                        }
                                                    }
                                                }
                                                input {
                                                    title = "Requested element namespace"
                                                    placeholder = "namespace"
                                                    css {
                                                        flexGrow = number(1.0)
                                                        minWidth = 120.px
                                                        background = Color(VerifierColors.SLATE_800)
                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                        borderRadius = 4.px
                                                        color = Color(VerifierColors.SLATE_100)
                                                        padding = Padding(3.px, 6.px)
                                                        fontSize = 11.px
                                                        fontFamily = FontFamily.monospace
                                                    }
                                                    value = alt.requestedElement.namespace
                                                    onChange = { ev ->
                                                        updateAlt(aIdx) { a ->
                                                            a.copy(requestedElement = a.requestedElement.copy(namespace = ev.target.value))
                                                        }
                                                    }
                                                }
                                                span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"/" }
                                                input {
                                                    title = "Requested element identifier"
                                                    placeholder = "elementIdentifier"
                                                    css {
                                                        flexGrow = number(1.0)
                                                        minWidth = 120.px
                                                        background = Color(VerifierColors.SLATE_800)
                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                        borderRadius = 4.px
                                                        color = Color(VerifierColors.SLATE_100)
                                                        padding = Padding(3.px, 6.px)
                                                        fontSize = 11.px
                                                        fontFamily = FontFamily.monospace
                                                    }
                                                    value = alt.requestedElement.elementIdentifier
                                                    onChange = { ev ->
                                                        updateAlt(aIdx) { a ->
                                                            a.copy(
                                                                requestedElement = a.requestedElement.copy(
                                                                    elementIdentifier = ev.target.value,
                                                                )
                                                            )
                                                        }
                                                    }
                                                }
                                                button {
                                                    title = "Remove alternative rule"
                                                    css {
                                                        background = Color("transparent")
                                                        border = None.none
                                                        color = Color(VerifierColors.RED_400)
                                                        cursor = Cursor.pointer
                                                        fontWeight = FontWeight.bold
                                                    }
                                                    onClick = {
                                                        updateDoc(docIdx) { d ->
                                                            d.copy(
                                                                alternativeDataElements = d.alternativeDataElements
                                                                    .filterIndexed { i, _ -> i != aIdx }
                                                            )
                                                        }
                                                    }
                                                    +"×"
                                                }
                                            }

                                            // OR options (alternativeSets)
                                            alt.alternativeSets.forEachIndexed { sIdx, set ->
                                                val defaultSetNs = set.lastOrNull()?.namespace?.takeIf { it.isNotBlank() }
                                                    ?: alt.requestedElement.namespace.ifBlank {
                                                        docReq.namespaces.firstOrNull()?.name ?: "org.iso.18013.5.1"
                                                    }
                                                div {
                                                    key = "alt-$aIdx-opt-$sIdx"
                                                    css {
                                                        background = Color(VerifierColors.SLATE_950)
                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                                        borderRadius = 6.px
                                                        padding = 8.px
                                                        marginLeft = 10.px
                                                        display = Display.flex
                                                        flexDirection = FlexDirection.column
                                                        gap = 6.px
                                                    }
                                                    div {
                                                        css {
                                                            display = Display.flex
                                                            justifyContent = JustifyContent.spaceBetween
                                                            alignItems = AlignItems.center
                                                            flexWrap = FlexWrap.wrap
                                                            gap = 6.px
                                                        }
                                                        div {
                                                            css {
                                                                display = Display.flex
                                                                alignItems = AlignItems.center
                                                                gap = 6.px
                                                                flexWrap = FlexWrap.wrap
                                                            }
                                                            span {
                                                                css {
                                                                    fontSize = 11.px
                                                                    color = Color(VerifierColors.EMERALD_400)
                                                                    fontWeight = FontWeight.bold
                                                                }
                                                                +if (sIdx == 0) "Option 1:" else "OR Option ${sIdx + 1}:"
                                                            }
                                                            if (sIdx == 0 && alt.alternativeSets.size > 1) {
                                                                badgeChip("Preferred", "#4c1d95", VerifierColors.VIOLET_400)
                                                            }
                                                        }
                                                        div {
                                                            css {
                                                                display = Display.flex
                                                                alignItems = AlignItems.center
                                                                gap = 4.px
                                                            }
                                                            renderOrderMoveButton(
                                                                label = "↑",
                                                                tooltip = "Move alternative option up",
                                                                isDisabled = sIdx == 0,
                                                                bgColor = VerifierColors.SLATE_800,
                                                                onAction = {
                                                                    updateAlt(aIdx) { a ->
                                                                        if (sIdx in 1 until a.alternativeSets.size) {
                                                                            a.copy(
                                                                                alternativeSets = a.alternativeSets
                                                                                    .swapped(sIdx, sIdx - 1)
                                                                            )
                                                                        } else {
                                                                            a
                                                                        }
                                                                    }
                                                                },
                                                            )
                                                            renderOrderMoveButton(
                                                                label = "↓",
                                                                tooltip = "Move alternative option down",
                                                                isDisabled = sIdx == alt.alternativeSets.lastIndex,
                                                                bgColor = VerifierColors.SLATE_800,
                                                                onAction = {
                                                                    updateAlt(aIdx) { a ->
                                                                        if (sIdx in 0 until a.alternativeSets.lastIndex) {
                                                                            a.copy(
                                                                                alternativeSets = a.alternativeSets
                                                                                    .swapped(sIdx, sIdx + 1)
                                                                            )
                                                                        } else {
                                                                            a
                                                                        }
                                                                    }
                                                                },
                                                            )
                                                            if (alt.alternativeSets.size > 1) {
                                                                button {
                                                                    title = "Remove alternative option"
                                                                    css {
                                                                        background = Color("transparent")
                                                                        border = None.none
                                                                        color = Color(VerifierColors.RED_400)
                                                                        fontSize = 11.px
                                                                        cursor = Cursor.pointer
                                                                    }
                                                                    onClick = {
                                                                        updateAlt(aIdx) { a ->
                                                                            a.copy(
                                                                                alternativeSets = a.alternativeSets
                                                                                    .filterIndexed { k, _ -> k != sIdx }
                                                                            )
                                                                        }
                                                                    }
                                                                    +"Remove"
                                                                }
                                                            }
                                                        }
                                                    }

                                                    // AND elements inside this option
                                                    set.forEachIndexed { elIdx, ref ->
                                                        div {
                                                            key = "alt-$aIdx-opt-$sIdx-el-$elIdx"
                                                            css {
                                                                display = Display.flex
                                                                gap = 6.px
                                                                alignItems = AlignItems.center
                                                                flexWrap = FlexWrap.wrap
                                                            }
                                                            if (elIdx > 0) {
                                                                span {
                                                                    css {
                                                                        background = Color("#1e3a8a")
                                                                        color = Color(VerifierColors.SKY_400)
                                                                        borderRadius = 4.px
                                                                        padding = Padding(1.px, 5.px)
                                                                        fontSize = 10.px
                                                                        fontWeight = FontWeight.bold
                                                                    }
                                                                    +"AND"
                                                                }
                                                            }
                                                            input {
                                                                title = "Alternative element namespace"
                                                                placeholder = "namespace"
                                                                css {
                                                                    flexGrow = number(1.0)
                                                                    minWidth = 120.px
                                                                    background = Color(VerifierColors.SLATE_800)
                                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                                    borderRadius = 4.px
                                                                    color = Color(VerifierColors.SLATE_100)
                                                                    padding = Padding(3.px, 6.px)
                                                                    fontSize = 11.px
                                                                    fontFamily = FontFamily.monospace
                                                                }
                                                                value = ref.namespace
                                                                onChange = { ev ->
                                                                    val nextVal = ev.target.value
                                                                    updateAlt(aIdx) { a ->
                                                                        a.copy(
                                                                            alternativeSets = a.alternativeSets
                                                                                .mapIndexed { k, s ->
                                                                                    if (k == sIdx) {
                                                                                        s.mapIndexed { j, r ->
                                                                                            if (j == elIdx) {
                                                                                                r.copy(namespace = nextVal)
                                                                                            } else {
                                                                                                r
                                                                                            }
                                                                                        }
                                                                                    } else {
                                                                                        s
                                                                                    }
                                                                                }
                                                                        )
                                                                    }
                                                                }
                                                            }
                                                            span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }; +"/" }
                                                            input {
                                                                title = "Alternative element identifier"
                                                                placeholder = "elementIdentifier"
                                                                css {
                                                                    flexGrow = number(1.0)
                                                                    minWidth = 120.px
                                                                    background = Color(VerifierColors.SLATE_800)
                                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                                    borderRadius = 4.px
                                                                    color = Color(VerifierColors.SLATE_100)
                                                                    padding = Padding(3.px, 6.px)
                                                                    fontSize = 11.px
                                                                    fontFamily = FontFamily.monospace
                                                                }
                                                                value = ref.elementIdentifier
                                                                onChange = { ev ->
                                                                    val nextVal = ev.target.value
                                                                    updateAlt(aIdx) { a ->
                                                                        a.copy(
                                                                            alternativeSets = a.alternativeSets
                                                                                .mapIndexed { k, s ->
                                                                                    if (k == sIdx) {
                                                                                        s.mapIndexed { j, r ->
                                                                                            if (j == elIdx) {
                                                                                                r.copy(
                                                                                                    elementIdentifier = nextVal
                                                                                                )
                                                                                            } else {
                                                                                                r
                                                                                            }
                                                                                        }
                                                                                    } else {
                                                                                        s
                                                                                    }
                                                                                }
                                                                        )
                                                                    }
                                                                }
                                                            }
                                                            if (set.size > 1) {
                                                                button {
                                                                    title = "Remove element from option"
                                                                    css {
                                                                        background = Color("transparent")
                                                                        border = None.none
                                                                        color = Color(VerifierColors.RED_400)
                                                                        cursor = Cursor.pointer
                                                                        fontWeight = FontWeight.bold
                                                                    }
                                                                    onClick = {
                                                                        updateAlt(aIdx) { a ->
                                                                            a.copy(
                                                                                alternativeSets = a.alternativeSets
                                                                                    .mapIndexed { k, s ->
                                                                                        if (k == sIdx) {
                                                                                            s.filterIndexed { j, _ ->
                                                                                                j != elIdx
                                                                                            }
                                                                                        } else {
                                                                                            s
                                                                                        }
                                                                                    }
                                                                            )
                                                                        }
                                                                    }
                                                                    +"×"
                                                                }
                                                            }
                                                        }
                                                    }

                                                    // Option action row: + Add Element (AND) + known element picker
                                                    div {
                                                        css {
                                                            display = Display.flex
                                                            gap = 6.px
                                                            flexWrap = FlexWrap.wrap
                                                            alignItems = AlignItems.center
                                                        }
                                                        button {
                                                            css {
                                                                padding = Padding(3.px, 8.px)
                                                                borderRadius = 4.px
                                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                                background = Color(VerifierColors.SLATE_900)
                                                                color = Color(VerifierColors.SKY_400)
                                                                fontSize = 11.px
                                                                cursor = Cursor.pointer
                                                            }
                                                            onClick = {
                                                                updateAlt(aIdx) { a ->
                                                                    a.copy(
                                                                        alternativeSets = a.alternativeSets
                                                                            .mapIndexed { k, s ->
                                                                                if (k == sIdx) {
                                                                                    s + ElementRefConfig(defaultSetNs, "")
                                                                                } else {
                                                                                    s
                                                                                }
                                                                            }
                                                                    )
                                                                }
                                                            }
                                                            +"+ Add Element (AND)"
                                                        }
                                                        if (knownAlternativeOptions.isNotEmpty()) {
                                                            select {
                                                                title = "Pick known alternative element"
                                                                value = ""
                                                                css {
                                                                    background = Color(VerifierColors.SLATE_900)
                                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                                    borderRadius = 4.px
                                                                    color = Color(VerifierColors.SLATE_300)
                                                                    fontSize = 11.px
                                                                    padding = Padding(3.px, 6.px)
                                                                }
                                                                onChange = { ev ->
                                                                    ev.target.value.toIntOrNull()?.let { kIdx ->
                                                                        knownAlternativeOptions.getOrNull(kIdx)?.let { chosen ->
                                                                            updateAlt(aIdx) { a ->
                                                                                a.copy(
                                                                                    alternativeSets = a.alternativeSets
                                                                                        .mapIndexed { k, s ->
                                                                                            if (k == sIdx && chosen !in s) {
                                                                                                if (s.lastOrNull()?.elementIdentifier?.isBlank() == true) {
                                                                                                    s.dropLast(1) + chosen
                                                                                                } else {
                                                                                                    s + chosen
                                                                                                }
                                                                                            } else {
                                                                                                s
                                                                                            }
                                                                                        }
                                                                                )
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                                option { key = "known-alt-pick-empty"; value = ""; +"+ Pick known element..." }
                                                                knownAlternativeOptions.forEachIndexed { kIdx, cand ->
                                                                    option {
                                                                        key = "known-alt-pick-$kIdx"
                                                                        value = kIdx.toString()
                                                                        +"${cand.namespace}/${cand.elementIdentifier}"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }

                                            // Rule footer: + Add Option (OR)
                                            val ruleDefaultNs = alt.alternativeSets.lastOrNull()?.lastOrNull()
                                                ?.namespace?.takeIf { it.isNotBlank() }
                                                ?: alt.requestedElement.namespace.ifBlank {
                                                    docReq.namespaces.firstOrNull()?.name ?: "org.iso.18013.5.1"
                                                }
                                            button {
                                                css {
                                                    alignSelf = AlignSelf.flexStart
                                                    marginLeft = 10.px
                                                    padding = Padding(4.px, 9.px)
                                                    borderRadius = 4.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_600))
                                                    background = Color("#064e3b")
                                                    color = Color(VerifierColors.EMERALD_400)
                                                    fontSize = 11.px
                                                    fontWeight = FontWeight.bold
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    updateAlt(aIdx) { a ->
                                                        a.copy(
                                                            alternativeSets = a.alternativeSets +
                                                                listOf(listOf(ElementRefConfig(ruleDefaultNs, "")))
                                                        )
                                                    }
                                                }
                                                +"+ Add Option (OR)"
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
                            val uc = if (enabled && config.useCases.isEmpty() && config.docRequests.isNotEmpty()) {
                                listOf(
                                    UseCaseConfig(
                                        mandatory = true,
                                        documentSets = listOf(DocumentSetConfig(config.docRequests.indices.toList())),
                                    )
                                )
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
                    +if (showUseCasesPanel) "Hide Details ▲" else "Configure UseCases & otherInfo ▼"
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
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                    div {
                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                        span { css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontWeight = FontWeight.bold }; +"Presets:" }
                        button {
                            disabled = config.docRequests.isEmpty()
                            css {
                                padding = Padding(4.px, 8.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(if (config.docRequests.isEmpty()) VerifierColors.SLATE_600 else VerifierColors.SKY_400)
                                fontSize = 11.px
                                cursor = if (config.docRequests.isEmpty()) Cursor.notAllowed else Cursor.pointer
                            }
                            onClick = {
                                val next = listOf(
                                    UseCaseConfig(
                                        mandatory = true,
                                        documentSets = listOf(DocumentSetConfig(config.docRequests.indices.toList())),
                                    )
                                )
                                props.onChangeConfig(config.copy(deviceRequestInfoEnabled = true, useCases = next))
                            }
                            +"All Together (AND)"
                        }
                        button {
                            disabled = config.docRequests.isEmpty()
                            css {
                                padding = Padding(4.px, 8.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(if (config.docRequests.isEmpty()) VerifierColors.SLATE_600 else VerifierColors.SKY_400)
                                fontSize = 11.px
                                cursor = if (config.docRequests.isEmpty()) Cursor.notAllowed else Cursor.pointer
                            }
                            onClick = {
                                val next = listOf(
                                    UseCaseConfig(
                                        mandatory = true,
                                        documentSets = config.docRequests.indices.map { DocumentSetConfig(listOf(it)) },
                                    )
                                )
                                props.onChangeConfig(config.copy(deviceRequestInfoEnabled = true, useCases = next))
                            }
                            +"Any One (OR)"
                        }
                        if (config.docRequests.size >= 2) {
                            button {
                                css { padding = Padding(4.px, 8.px); borderRadius = 6.px; border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)); background = Color(VerifierColors.SLATE_800); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                                onClick = {
                                    val next = listOf(
                                        UseCaseConfig(
                                            mandatory = true,
                                            documentSets = listOf(DocumentSetConfig(listOf(0))),
                                        ),
                                        UseCaseConfig(
                                            mandatory = false,
                                            documentSets = config.docRequests.indices.drop(1).map { DocumentSetConfig(listOf(it)) },
                                        ),
                                    )
                                    props.onChangeConfig(config.copy(deviceRequestInfoEnabled = true, useCases = next))
                                }
                                +"Required + Optional"
                            }
                        }
                    }
                    button {
                        disabled = config.docRequests.isEmpty()
                        css {
                            padding = Padding(5.px, 10.px)
                            borderRadius = 6.px
                            border = None.none
                            background = Color(if (config.docRequests.isEmpty()) VerifierColors.SLATE_700 else VerifierColors.BLUE_600)
                            color = Color(if (config.docRequests.isEmpty()) VerifierColors.SLATE_400 else "#ffffff")
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            cursor = if (config.docRequests.isEmpty()) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = {
                            val next = config.useCases + UseCaseConfig(
                                mandatory = true,
                                documentSets = listOf(DocumentSetConfig(config.docRequests.indices.toList())),
                            )
                            props.onChangeConfig(config.copy(deviceRequestInfoEnabled = true, useCases = next))
                        }
                        +"+ Add UseCase"
                    }
                }

                // Live Boolean Summary
                div {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 6.px
                        padding = Padding(6.px, 10.px)
                        fontSize = 11.px
                        color = Color(VerifierColors.SLATE_300)
                        fontFamily = FontFamily.monospace
                    }
                    +formatUseCasesSummary()
                }

                config.useCases.forEachIndexed { ucIdx, uc ->
                    div {
                        key = uc.id
                        css { background = Color(VerifierColors.SLATE_800); padding = 12.px; borderRadius = 8.px; display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                            div {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px }
                                span { css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"UseCase #${ucIdx + 1}" }
                                button {
                                    css {
                                        padding = Padding(2.px, 8.px)
                                        borderRadius = 10.px
                                        border = Border(
                                            1.px,
                                            LineStyle.solid,
                                            Color(if (uc.mandatory) VerifierColors.EMERALD_400 else VerifierColors.SLATE_600),
                                        )
                                        background = Color(if (uc.mandatory) "#064e3b" else VerifierColors.SLATE_900)
                                        color = Color(if (uc.mandatory) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300)
                                        fontSize = 11.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    title = "Toggle Mandatory / Optional"
                                    onClick = {
                                        val nextUcs = config.useCases.mapIndexed { i, u ->
                                            if (i == ucIdx) u.copy(mandatory = !u.mandatory) else u
                                        }
                                        props.onChangeConfig(config.copy(useCases = nextUcs))
                                    }
                                    +if (uc.mandatory) "Mandatory" else "Optional"
                                }
                            }
                            div {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px }
                                renderOrderMoveButton(
                                    label = "↑",
                                    tooltip = "Move UseCase up",
                                    isDisabled = ucIdx == 0,
                                    bgColor = VerifierColors.SLATE_900,
                                    onAction = {
                                        props.onChangeConfig(config.copy(useCases = config.useCases.swapped(ucIdx, ucIdx - 1)))
                                    },
                                )
                                renderOrderMoveButton(
                                    label = "↓",
                                    tooltip = "Move UseCase down",
                                    isDisabled = ucIdx == config.useCases.lastIndex,
                                    bgColor = VerifierColors.SLATE_900,
                                    onAction = {
                                        props.onChangeConfig(config.copy(useCases = config.useCases.swapped(ucIdx, ucIdx + 1)))
                                    },
                                )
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
                        }

                        // DocumentSets
                        uc.documentSets.forEachIndexed { dsIdx, ds ->
                            div {
                                key = "ds-$dsIdx"
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; flexWrap = FlexWrap.wrap; gap = 8.px; alignItems = AlignItems.center; background = Color(VerifierColors.SLATE_900); padding = 8.px; borderRadius = 6.px }
                                div {
                                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px; alignItems = AlignItems.center }
                                    span { css { fontSize = 11.px; color = Color(VerifierColors.EMERALD_400); fontWeight = FontWeight.bold }; +"Option ${dsIdx + 1}:" }
                                    config.docRequests.forEachIndexed { dIdx, dr ->
                                        val selected = dIdx in ds.docRequestIds
                                        button {
                                            key = "ds-doc-$dIdx-${dr.id}"
                                            css {
                                                padding = Padding(3.px, 8.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(if (selected) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                                                background = Color(if (selected) "#0c4a6e" else VerifierColors.SLATE_950)
                                                color = Color(if (selected) "#e0f2fe" else VerifierColors.SLATE_300)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                val nextIds = if (selected) {
                                                    ds.docRequestIds.filter { it != dIdx }
                                                } else {
                                                    (ds.docRequestIds + dIdx).distinct().sorted()
                                                }
                                                val nextUcs = config.useCases.mapIndexed { i, u ->
                                                    if (i == ucIdx) {
                                                        u.copy(
                                                            documentSets = u.documentSets.mapIndexed { k, s ->
                                                                if (k == dsIdx) s.copy(docRequestIds = nextIds) else s
                                                            }
                                                        )
                                                    } else {
                                                        u
                                                    }
                                                }
                                                props.onChangeConfig(config.copy(useCases = nextUcs))
                                            }
                                            +if (selected) "✓ ${docRequestDisplayLabel(dIdx, dr)}" else docRequestDisplayLabel(dIdx, dr)
                                        }
                                    }
                                }
                                div {
                                    css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px }
                                    renderOrderMoveButton(
                                        label = "↑",
                                        tooltip = "Move Option up",
                                        isDisabled = dsIdx == 0,
                                        bgColor = VerifierColors.SLATE_800,
                                        onAction = {
                                            val nextUcs = config.useCases.mapIndexed { i, u ->
                                                if (i == ucIdx) u.copy(documentSets = u.documentSets.swapped(dsIdx, dsIdx - 1)) else u
                                            }
                                            props.onChangeConfig(config.copy(useCases = nextUcs))
                                        },
                                    )
                                    renderOrderMoveButton(
                                        label = "↓",
                                        tooltip = "Move Option down",
                                        isDisabled = dsIdx == uc.documentSets.lastIndex,
                                        bgColor = VerifierColors.SLATE_800,
                                        onAction = {
                                            val nextUcs = config.useCases.mapIndexed { i, u ->
                                                if (i == ucIdx) u.copy(documentSets = u.documentSets.swapped(dsIdx, dsIdx + 1)) else u
                                            }
                                            props.onChangeConfig(config.copy(useCases = nextUcs))
                                        },
                                    )
                                    if (uc.documentSets.size > 1) {
                                        button {
                                            css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); fontSize = 11.px; cursor = Cursor.pointer }
                                            onClick = {
                                                val nextUcs = config.useCases.mapIndexed { i, u ->
                                                    if (i == ucIdx) {
                                                        u.copy(documentSets = u.documentSets.filterIndexed { k, _ -> k != dsIdx })
                                                    } else {
                                                        u
                                                    }
                                                }
                                                props.onChangeConfig(config.copy(useCases = nextUcs))
                                            }
                                            +"Remove"
                                        }
                                    }
                                }
                            }
                        }
                        button {
                            css { alignSelf = AlignSelf.flexStart; padding = Padding(4.px, 8.px); borderRadius = 4.px; border = None.none; background = Color(VerifierColors.SLATE_700); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                            onClick = {
                                val nextUcs = config.useCases.mapIndexed { i, u ->
                                    if (i == ucIdx) u.copy(documentSets = u.documentSets + DocumentSetConfig(listOf(0))) else u
                                }
                                props.onChangeConfig(config.copy(useCases = nextUcs))
                            }
                            +"+ Add DocumentSet Option"
                        }

                        // Purpose Hints (ISO 18013-5 UseCase.purposeHints)
                        val dupControllers = findDuplicatePurposeHintControllerIds(uc.purposeHints)
                        div {
                            css {
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 6.px
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 6.px
                                padding = 8.px
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                                span {
                                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                                    +"Purpose Hints (ISO 18013-5 purposeHints)"
                                }
                                span {
                                    css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                                    +"Controller $ISO_18013_PURPOSE_CONTROLLER_ID presets or custom controller IDs"
                                }
                            }
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px; alignItems = AlignItems.center }
                                ISO_18013_STANDARD_PURPOSE_HINTS.forEach { (presetCode, presetLabel) ->
                                    val isActivePreset = uc.purposeHints.any {
                                        it.namespace.trim() == ISO_18013_PURPOSE_CONTROLLER_ID && it.code == presetCode
                                    }
                                    button {
                                        key = "ph-preset-$ucIdx-$presetCode"
                                        css {
                                            padding = Padding(3.px, 8.px)
                                            borderRadius = 6.px
                                            border = Border(
                                                1.px,
                                                LineStyle.solid,
                                                Color(if (isActivePreset) VerifierColors.EMERALD_400 else VerifierColors.SLATE_600),
                                            )
                                            background = Color(if (isActivePreset) "#064e3b" else VerifierColors.SLATE_800)
                                            color = Color(if (isActivePreset) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300)
                                            fontSize = 11.px
                                            fontWeight = if (isActivePreset) FontWeight.bold else FontWeight.normal
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            val nextUcs = config.useCases.mapIndexed { i, u ->
                                                if (i == ucIdx) {
                                                    u.copy(purposeHints = toggleIsoPurposeHint(u.purposeHints, presetCode))
                                                } else {
                                                    u
                                                }
                                            }
                                            props.onChangeConfig(config.copy(useCases = nextUcs))
                                        }
                                        +if (isActivePreset) "✓ $presetLabel" else presetLabel
                                    }
                                }
                            }
                            if (dupControllers.isNotEmpty()) {
                                div {
                                    css {
                                        background = Color("#451a03")
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                                        borderRadius = 6.px
                                        padding = Padding(4.px, 8.px)
                                        fontSize = 11.px
                                        color = Color("#fde68a")
                                    }
                                    +"Duplicate controller ID(s): ${dupControllers.joinToString(", ")}. Each UseCase maps a controller ID to one integer purpose code."
                                }
                            }
                            uc.purposeHints.forEachIndexed { hintIdx, hint ->
                                div {
                                    key = "ph-row-$ucIdx-$hintIdx"
                                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px; alignItems = AlignItems.center }
                                    input {
                                        css {
                                            flexGrow = number(1.0)
                                            minWidth = 190.px
                                            background = Color(VerifierColors.SLATE_800)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            color = Color(VerifierColors.SLATE_100)
                                            padding = Padding(4.px, 8.px)
                                            borderRadius = 6.px
                                            fontSize = 11.px
                                            fontFamily = FontFamily.monospace
                                        }
                                        placeholder = "Controller ID (e.g. org.iso.jtc1.sc17)"
                                        value = hint.namespace
                                        onChange = { ev ->
                                            val nextNs = ev.target.value
                                            val nextUcs = config.useCases.mapIndexed { i, u ->
                                                if (i == ucIdx) {
                                                    val nextHints = u.purposeHints.mapIndexed { hI, h ->
                                                        if (hI == hintIdx) h.copy(namespace = nextNs) else h
                                                    }
                                                    u.copy(purposeHints = nextHints)
                                                } else {
                                                    u
                                                }
                                            }
                                            props.onChangeConfig(config.copy(useCases = nextUcs))
                                        }
                                    }
                                    input {
                                        type = "number".unsafeCast<InputType>()
                                        css {
                                            width = 76.px
                                            background = Color(VerifierColors.SLATE_800)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            color = Color(VerifierColors.SLATE_100)
                                            padding = Padding(4.px, 8.px)
                                            borderRadius = 6.px
                                            fontSize = 11.px
                                            fontFamily = FontFamily.monospace
                                        }
                                        placeholder = "Code"
                                        value = hint.code.toString()
                                        onChange = { ev ->
                                            val parsed = ev.target.value.trim().toIntOrNull()
                                            if (parsed != null) {
                                                val nextUcs = config.useCases.mapIndexed { i, u ->
                                                    if (i == ucIdx) {
                                                        val nextHints = u.purposeHints.mapIndexed { hI, h ->
                                                            if (hI == hintIdx) h.copy(code = parsed) else h
                                                        }
                                                        u.copy(purposeHints = nextHints)
                                                    } else {
                                                        u
                                                    }
                                                }
                                                props.onChangeConfig(config.copy(useCases = nextUcs))
                                            }
                                        }
                                    }
                                    if (hint.namespace.trim() == ISO_18013_PURPOSE_CONTROLLER_ID) {
                                        span {
                                            css { fontSize = 10.px; color = Color(VerifierColors.EMERALD_400) }
                                            +describePurposeHint(hint.namespace, hint.code)
                                        }
                                    }
                                    button {
                                        css { background = Color("transparent"); border = None.none; color = Color(VerifierColors.RED_400); fontSize = 11.px; cursor = Cursor.pointer }
                                        onClick = {
                                            val nextUcs = config.useCases.mapIndexed { i, u ->
                                                if (i == ucIdx) {
                                                    u.copy(purposeHints = u.purposeHints.filterIndexed { hI, _ -> hI != hintIdx })
                                                } else {
                                                    u
                                                }
                                            }
                                            props.onChangeConfig(config.copy(useCases = nextUcs))
                                        }
                                        +"Remove"
                                    }
                                }
                            }
                            button {
                                css { alignSelf = AlignSelf.flexStart; padding = Padding(4.px, 8.px); borderRadius = 4.px; border = None.none; background = Color(VerifierColors.SLATE_800); color = Color(VerifierColors.SKY_400); fontSize = 11.px; cursor = Cursor.pointer }
                                onClick = {
                                    val nextUcs = config.useCases.mapIndexed { i, u ->
                                        if (i == ucIdx) {
                                            u.copy(purposeHints = u.purposeHints + PurposeHintConfig(namespace = "", code = 1))
                                        } else {
                                            u
                                        }
                                    }
                                    props.onChangeConfig(config.copy(useCases = nextUcs))
                                }
                                +"+ Add Custom Purpose Hint"
                            }
                        }
                    }
                }

                renderOtherInfoEntriesEditor(
                    title = "DeviceRequestInfo.otherInfo (Proprietary / RFU Entries)",
                    helperText = "Optional CBOR Diagnostic Notation (CDN) entries on top-level DeviceRequestInfo " +
                        "(\"useCases\" is reserved and configured above).",
                    entries = config.deviceRequestOtherInfo,
                    keyPlaceholder = "Extension key (e.g. x-request-meta)",
                    valuePlaceholder = "CDN value (e.g. {\"tier\": 2})",
                    onEntriesChanged = { nextOther ->
                        props.onChangeConfig(config.copy(deviceRequestOtherInfo = nextOther))
                    },
                )
            }
        }
    }
}

private fun react.ChildrenBuilder.renderOtherInfoEntriesEditor(
    title: String,
    helperText: String,
    entries: List<OtherInfoEntryConfig>,
    keyPlaceholder: String,
    valuePlaceholder: String,
    onEntriesChanged: (List<OtherInfoEntryConfig>) -> Unit,
) {
    div {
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
            css {
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 6.px
            }
            span {
                css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                +title
            }
            button {
                css {
                    padding = Padding(3.px, 8.px)
                    borderRadius = 5.px
                    border = None.none
                    background = Color(VerifierColors.SLATE_700)
                    color = Color(VerifierColors.SKY_400)
                    fontSize = 11.px
                    cursor = Cursor.pointer
                }
                onClick = {
                    onEntriesChanged(entries + OtherInfoEntryConfig("", ""))
                }
                +"+ Add Entry"
            }
        }
        p {
            css { margin = 0.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
            +helperText
        }
        entries.forEachIndexed { entryIdx, entry ->
            div {
                key = "oi-$entryIdx"
                css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                input {
                    css {
                        width = 160.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        borderRadius = 5.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                        padding = Padding(4.px, 8.px)
                    }
                    placeholder = keyPlaceholder
                    value = entry.key
                    onChange = { ev ->
                        val nextKey = ev.target.value
                        onEntriesChanged(
                            entries.mapIndexed { idx, cur ->
                                if (idx == entryIdx) cur.copy(key = nextKey) else cur
                            }
                        )
                    }
                }
                input {
                    css {
                        flexGrow = number(1.0)
                        minWidth = 180.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        borderRadius = 5.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                        padding = Padding(4.px, 8.px)
                    }
                    placeholder = valuePlaceholder
                    value = entry.cdnValue
                    onChange = { ev ->
                        val nextVal = ev.target.value
                        onEntriesChanged(
                            entries.mapIndexed { idx, cur ->
                                if (idx == entryIdx) cur.copy(cdnValue = nextVal) else cur
                            }
                        )
                    }
                }
                button {
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color(VerifierColors.RED_400)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        onEntriesChanged(entries.filterIndexed { idx, _ -> idx != entryIdx })
                    }
                    +"Remove"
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
