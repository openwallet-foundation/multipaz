@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.wallet

import emotion.react.css
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isNotEmpty
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.crypto.Algorithm
import org.multipaz.document.Document
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentType
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.availableSigningAlgorithmOptions
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.util.toBase64
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useState
import web.cssom.AlignItems
import web.cssom.Auto
import web.cssom.Border
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.integer
import web.cssom.pct
import web.cssom.px
import web.file.FileReader
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType

private const val MAX_PORTRAIT_FILE_BYTES = 5L * 1024L * 1024L

private data class EditableClaimField(
    val id: String,
    val label: String,
    val kind: String, // "string", "date", "boolean", "number"
    val value: String,
    val namespace: String?,
)

external interface WalletAddDocumentModalProps : Props {
    var isOpen: Boolean
    var runtime: WebWalletRuntime?
    var onClose: () -> Unit
    var onDocumentCreated: (Document) -> Unit
}

/**
 * Modal for issuing a new client-side self-signed ISO mdoc and/or SD-JWT VC credential inside
 * the opt-in Web Wallet.
 */
val WalletAddDocumentModal = FC<WalletAddDocumentModalProps> { props ->
    val runtime = props.runtime
    if (!props.isOpen || runtime == null) {
        return@FC
    }

    val docTypes = runtime.documentTypeRepository.documentTypes
    val supportedDeviceAlgs = runtime.supportedDeviceKeyAlgorithms
    val deviceKeyOptions = availableSigningAlgorithmOptions().filter {
        it.algorithm in supportedDeviceAlgs
    }
    val defaultDeviceAlg = deviceKeyOptions.firstOrNull { it.algorithm == Algorithm.ESP256 }?.algorithm
        ?: deviceKeyOptions.firstOrNull()?.algorithm
        ?: Algorithm.ESP256

    var selectedTypeName by useState(docTypes.firstOrNull()?.displayName ?: "")
    var issueMdoc by useState(true)
    var issueSdJwt by useState(false)
    var deviceKeyAlgorithm by useState(defaultDeviceAlg)
    var displayNameOverride by useState("")
    var fields by useState<List<EditableClaimField>>(emptyList())
    var portraitBytes by useState<ByteString?>(WebWalletCredentialIssuer.defaultPortraitBytes())
    var portraitMime by useState("image/jpeg")
    var errorMsg by useState<String?>(null)
    var issuing by useState(false)

    val activeDocType = docTypes.firstOrNull { it.displayName == selectedTypeName }
        ?: docTypes.firstOrNull()

    fun resetFieldsForType(docType: DocumentType?) {
        if (docType == null) {
            fields = emptyList()
            return
        }
        issueMdoc = docType.mdocDocumentType != null
        issueSdJwt = docType.jsonDocumentType != null
        deviceKeyAlgorithm = defaultDeviceAlg
        displayNameOverride = ""
        portraitBytes = WebWalletCredentialIssuer.defaultPortraitBytes()
        portraitMime = "image/jpeg"
        errorMsg = null

        val mdocDefaults = WebWalletCredentialIssuer.buildDefaultMdocDataElements(docType)
        val jsonDefaults = WebWalletCredentialIssuer.buildDefaultJsonClaims(docType)
        val collected = linkedMapOf<String, EditableClaimField>()

        docType.mdocDocumentType?.namespaces?.forEach { (nsName, ns) ->
            ns.dataElements.forEach { (deName, de) ->
                val raw = mdocDefaults[Pair(nsName, deName)] ?: return@forEach
                val attrType = de.attribute.type
                val parsed = dataItemToEditableField(
                    id = deName,
                    label = de.attribute.displayName,
                    attrType = attrType,
                    item = raw,
                    namespace = nsName,
                )
                if (parsed != null && deName !in collected) {
                    collected[deName] = parsed
                }
            }
        }

        docType.jsonDocumentType?.claims?.forEach { (claimName, attr) ->
            if (claimName.contains('.') || claimName in collected) return@forEach
            if (attr.type == DocumentAttributeType.Picture || attr.embeddedAttributes.isNotEmpty()) return@forEach
            val raw = jsonDefaults[claimName] as? JsonPrimitive ?: return@forEach
            val parsed = jsonPrimitiveToEditableField(
                id = claimName,
                label = attr.displayName,
                attrType = attr.type,
                primitive = raw,
            )
            if (parsed != null) {
                collected[claimName] = parsed
            }
        }

        fields = collected.values.toList()
    }

    useEffect(props.isOpen, selectedTypeName) {
        if (props.isOpen) {
            resetFieldsForType(activeDocType)
        }
    }

    fun handlePortraitUpload(file: web.file.File) {
        if (file.size.toDouble() > MAX_PORTRAIT_FILE_BYTES) {
            errorMsg = "Portrait image exceeds 5 MiB limit"
            return
        }
        val mime = file.type.lowercase()
        if (mime.isNotBlank() && mime !in setOf("image/jpeg", "image/jpg", "image/png", "image/webp")) {
            errorMsg = "Unsupported portrait image type '$mime' (expected JPEG, PNG, or WebP)"
            return
        }
        val reader = FileReader()
        reader.asDynamic().onload = {
            try {
                val buf = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                portraitBytes = ByteString(Int8Array(buf).toByteArray())
                portraitMime = if (mime.isNotBlank()) mime else "image/jpeg"
                errorMsg = null
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                errorMsg = e.message ?: "Failed reading portrait image"
            }
        }
        reader.readAsArrayBuffer(file)
    }

    fun handleIssue() {
        val docType = activeDocType ?: return
        if (!issueMdoc && !issueSdJwt) {
            errorMsg = "Select at least one credential format (ISO mdoc or SD-JWT VC)."
            return
        }
        issuing = true
        errorMsg = null
        mainScope.launch {
            try {
                val mdocMap = WebWalletCredentialIssuer.buildDefaultMdocDataElements(docType).toMutableMap()
                val jsonMap = WebWalletCredentialIssuer.buildDefaultJsonClaims(docType).toMutableMap()

                for (field in fields) {
                    if (docType.mdocDocumentType != null) {
                        for ((nsName, ns) in docType.mdocDocumentType!!.namespaces) {
                            val de = ns.dataElements[field.id] ?: continue
                            val item = editableFieldToDataItem(field, de.attribute.type)
                            if (item != null) {
                                mdocMap[Pair(nsName, field.id)] = item
                            }
                        }
                    }
                    val jsonAttr = docType.jsonDocumentType?.claims?.get(field.id)
                    if (jsonAttr != null || jsonMap.containsKey(field.id)) {
                        val prim = editableFieldToJsonPrimitive(field, jsonAttr?.type)
                        if (prim != null) {
                            jsonMap[field.id] = prim
                        }
                    }
                }

                val jsonObj = buildJsonObject {
                    for ((k, v) in jsonMap) {
                        put(k, v)
                    }
                }

                val doc = runtime.issueDocument(
                    documentType = docType,
                    issueMdoc = issueMdoc && docType.mdocDocumentType != null,
                    issueSdJwt = issueSdJwt && docType.jsonDocumentType != null,
                    portraitBytes = portraitBytes,
                    mdocDataElements = mdocMap,
                    jsonClaims = jsonObj,
                    displayNameOverride = displayNameOverride.trim().takeIf { it.isNotEmpty() },
                    deviceKeyAlgorithm = deviceKeyAlgorithm,
                )
                props.onDocumentCreated(doc)
                props.onClose()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                errorMsg = e.message ?: e::class.simpleName
            } finally {
                issuing = false
            }
        }
    }

    val iacaSummary = runtime.getActiveIacaSummary()

    div {
        css {
            position = Position.fixed
            top = 0.px
            left = 0.px
            right = 0.px
            bottom = 0.px
            backgroundColor = Color("rgba(2, 6, 23, 0.8)")
            zIndex = integer(2050)
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 8.px
            }
        }
        onClick = { props.onClose() }

        div {
            css {
                width = 100.pct
                maxWidth = 680.px
                maxHeightDvh(90)
                overflowY = Auto.auto
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 14.px
                padding = 20.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
                color = Color(VerifierColors.SLATE_100)
            }
            onClick = { event -> event.stopPropagation() }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                }
                h3 {
                    css { margin = 0.px; fontSize = 18.px; color = Color("#ffffff") }
                    +"Issue Self-Signed Test Credential"
                }
                button {
                    css {
                        padding = Padding(6.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_300)
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"✕"
                }
            }

            span {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                +"Signed locally using active IACA '${iacaSummary.displayName}' (${iacaSummary.algorithmLabel})."
            }

            errorMsg?.let { msg ->
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 12.px
                        color = Color("#fecaca")
                    }
                    +msg
                }
            }

            // Document Type Selector
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                label {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                    +"Document Type"
                }
                select {
                    value = selectedTypeName
                    css {
                        width = 100.pct
                        padding = 8.px
                        borderRadius = 8.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        color = Color(VerifierColors.SLATE_100)
                        fontSize = 13.px
                    }
                    onChange = { event ->
                        selectedTypeName = event.target.unsafeCast<HTMLSelectElement>().value
                    }
                    docTypes.forEach { dt ->
                        option {
                            key = dt.displayName
                            value = dt.displayName
                            +dt.displayName
                        }
                    }
                }
            }

            // Format toggles
            if (activeDocType != null) {
                div {
                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 14.px; alignItems = AlignItems.center }
                    label {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 13.px }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            disabled = activeDocType.mdocDocumentType == null
                            checked = issueMdoc && activeDocType.mdocDocumentType != null
                            onChange = { event -> issueMdoc = event.target.checked }
                        }
                        +"ISO mdoc (${activeDocType.mdocDocumentType?.docType ?: "unsupported"})"
                    }
                    label {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 13.px }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            disabled = activeDocType.jsonDocumentType == null
                            checked = issueSdJwt && activeDocType.jsonDocumentType != null
                            onChange = { event -> issueSdJwt = event.target.checked }
                        }
                        +"SD-JWT VC (${activeDocType.jsonDocumentType?.vct ?: "unsupported"})"
                    }
                }

                val needsKeyBoundDeviceKey =
                    (issueMdoc && activeDocType.mdocDocumentType?.keyBound == true) ||
                        (issueSdJwt && activeDocType.jsonDocumentType?.keyBound == true)
                if (needsKeyBoundDeviceKey && deviceKeyOptions.isNotEmpty()) {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                        label {
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                            +"Credential Device Key Algorithm"
                        }
                        select {
                            value = deviceKeyAlgorithm.name
                            css {
                                width = 100.pct
                                padding = 8.px
                                borderRadius = 8.px
                                background = Color(VerifierColors.SLATE_950)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 13.px
                            }
                            onChange = { event ->
                                deviceKeyAlgorithm = Algorithm.valueOf(
                                    event.target.unsafeCast<HTMLSelectElement>().value
                                )
                            }
                            deviceKeyOptions.forEach { opt ->
                                option {
                                    key = opt.algorithm.name
                                    value = opt.algorithm.name
                                    +opt.displayName
                                }
                            }
                        }
                    }
                }
            }

            // Portrait + Label
            div {
                css {
                    display = Display.flex
                    gap = 12.px
                    flexWrap = FlexWrap.wrap
                    alignItems = AlignItems.center
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 10.px
                    padding = 10.px
                }
                portraitBytes?.takeIf { it.isNotEmpty() }?.let { bytes ->
                    img {
                        src = "data:$portraitMime;base64,${bytes.toBase64()}"
                        alt = "Holder portrait"
                        css {
                            width = 48.px
                            height = 60.px
                            objectFit = "cover".unsafeCast<web.cssom.ObjectFit>()
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        }
                    }
                }
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px; flexGrow = web.cssom.number(1.0) }
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Optional custom card label (defaults to holder name)"
                        value = displayNameOverride
                        css {
                            width = 100.pct
                            boxSizing = BoxSizing.borderBox
                            padding = 7.px
                            borderRadius = 6.px
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 12.px
                        }
                        onChange = { event ->
                            displayNameOverride = event.target.unsafeCast<HTMLInputElement>().value
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                        span {
                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                            +"Custom portrait (optional):"
                        }
                        input {
                            type = "file".unsafeCast<InputType>()
                            accept = "image/jpeg,image/png,image/webp"
                            onChange = { event ->
                                val files = event.target.unsafeCast<HTMLInputElement>().files
                                if (files != null && files.length > 0) {
                                    handlePortraitUpload(files.item(0)!!)
                                }
                            }
                        }
                    }
                }
            }

            // Editable Claims
            if (fields.isNotEmpty()) {
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    span {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                        +"Credential Claims (${fields.size})"
                    }
                    fields.forEachIndexed { idx, field ->
                        div {
                            key = field.id
                            css {
                                display = Display.flex
                                justifyContent = JustifyContent.spaceBetween
                                alignItems = AlignItems.center
                                gap = 10.px
                                flexWrap = FlexWrap.wrap
                            }
                            label {
                                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); minWidth = 170.px }
                                +"${field.label} (${field.id})"
                            }
                            if (field.kind == "boolean") {
                                input {
                                    type = "checkbox".unsafeCast<InputType>()
                                    checked = field.value == "true"
                                    onChange = { event ->
                                        val next = fields.toMutableList()
                                        next[idx] = field.copy(value = event.target.checked.toString())
                                        fields = next
                                    }
                                }
                            } else {
                                input {
                                    type = (if (field.kind == "date") "date" else "text").unsafeCast<InputType>()
                                    value = field.value
                                    css {
                                        flexGrow = web.cssom.number(1.0)
                                        minWidth = 180.px
                                        padding = 6.px
                                        borderRadius = 6.px
                                        background = Color(VerifierColors.SLATE_950)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                    onChange = { event ->
                                        val next = fields.toMutableList()
                                        next[idx] = field.copy(value = event.target.unsafeCast<HTMLInputElement>().value)
                                        fields = next
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Footer
            div {
                css { display = Display.flex; justifyContent = JustifyContent.flexEnd; gap = 10.px }
                button {
                    css {
                        padding = Padding(8.px, 14.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_100)
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"Cancel"
                }
                button {
                    disabled = issuing || activeDocType == null || (!issueMdoc && !issueSdJwt)
                    css {
                        padding = Padding(8.px, 16.px)
                        borderRadius = 8.px
                        border = web.cssom.None.none
                        background = Color(VerifierColors.BLUE_600)
                        color = Color("#ffffff")
                        fontWeight = FontWeight.bold
                        cursor = if (issuing) Cursor.wait else Cursor.pointer
                    }
                    onClick = { handleIssue() }
                    +if (issuing) "Issuing..." else "Issue Credential"
                }
            }
        }
    }
}

private fun dataItemToEditableField(
    id: String,
    label: String,
    attrType: DocumentAttributeType,
    item: DataItem,
    namespace: String,
): EditableClaimField? = when (attrType) {
    is DocumentAttributeType.String -> (item as? Tstr)?.value?.let {
        EditableClaimField(id = id, label = label, kind = "string", value = it, namespace = namespace)
    }
    is DocumentAttributeType.StringOptions -> (item as? Tstr)?.value?.let {
        EditableClaimField(id = id, label = label, kind = "string", value = it, namespace = namespace)
    }
    is DocumentAttributeType.Boolean -> (item as? Simple)?.takeIf {
        it == Simple.TRUE || it == Simple.FALSE
    }?.let {
        EditableClaimField(
            id = id,
            label = label,
            kind = "boolean",
            value = (it == Simple.TRUE).toString(),
            namespace = namespace,
        )
    }
    is DocumentAttributeType.Number -> (item as? Uint)?.let {
        EditableClaimField(id = id, label = label, kind = "number", value = it.value.toString(), namespace = namespace)
    }
    is DocumentAttributeType.IntegerOptions -> (item as? Uint)?.let {
        EditableClaimField(id = id, label = label, kind = "number", value = it.value.toString(), namespace = namespace)
    }
    is DocumentAttributeType.Date -> {
        val dateStr = ((item as? Tagged)?.taggedItem as? Tstr)?.value
        dateStr?.let {
            EditableClaimField(id = id, label = label, kind = "date", value = it, namespace = namespace)
        }
    }
    else -> null
}

private fun jsonPrimitiveToEditableField(
    id: String,
    label: String,
    attrType: DocumentAttributeType,
    primitive: JsonPrimitive,
): EditableClaimField? = when (attrType) {
    is DocumentAttributeType.Boolean -> primitive.booleanOrNull?.let {
        EditableClaimField(id = id, label = label, kind = "boolean", value = it.toString(), namespace = null)
    }
    is DocumentAttributeType.Number,
    is DocumentAttributeType.IntegerOptions -> primitive.longOrNull?.let {
        EditableClaimField(id = id, label = label, kind = "number", value = it.toString(), namespace = null)
    }
    is DocumentAttributeType.Date -> primitive.takeIf { it.isString }?.contentOrNull?.let {
        EditableClaimField(id = id, label = label, kind = "date", value = it, namespace = null)
    }
    is DocumentAttributeType.String,
    is DocumentAttributeType.StringOptions -> primitive.takeIf { it.isString }?.contentOrNull?.let {
        EditableClaimField(id = id, label = label, kind = "string", value = it, namespace = null)
    }
    else -> null
}

private fun editableFieldToDataItem(
    field: EditableClaimField,
    attrType: DocumentAttributeType,
): DataItem? = when (attrType) {
    is DocumentAttributeType.String,
    is DocumentAttributeType.StringOptions -> field.value.toDataItem()
    is DocumentAttributeType.Boolean -> (field.value == "true").toDataItem()
    is DocumentAttributeType.Number,
    is DocumentAttributeType.IntegerOptions -> field.value.toLongOrNull()?.toDataItem()
    is DocumentAttributeType.Date -> try {
        LocalDate.parse(field.value).toDataItemFullDate()
    } catch (_: Exception) {
        null
    }
    else -> null
}

private fun editableFieldToJsonPrimitive(
    field: EditableClaimField,
    attrType: DocumentAttributeType?,
): JsonPrimitive? = when {
    field.kind == "boolean" || attrType is DocumentAttributeType.Boolean ->
        JsonPrimitive(field.value == "true")
    field.kind == "number" || attrType is DocumentAttributeType.Number || attrType is DocumentAttributeType.IntegerOptions ->
        field.value.toLongOrNull()?.let { JsonPrimitive(it) }
    else -> JsonPrimitive(field.value)
}
