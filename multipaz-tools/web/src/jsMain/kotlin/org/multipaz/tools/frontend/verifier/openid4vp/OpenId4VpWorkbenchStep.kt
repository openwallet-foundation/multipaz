@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.tools.frontend.verifier.BuiltInPoolStatus
import org.multipaz.tools.frontend.verifier.EphemeralReaderKey
import org.multipaz.tools.frontend.verifier.ImportedReaderKey
import org.multipaz.tools.frontend.verifier.KeyRefs
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.badgeChip
import org.multipaz.tools.frontend.verifier.defaultVerifierZkSystemRepository
import org.multipaz.tools.frontend.verifier.newUiId
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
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
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Margin
import web.cssom.None
import web.cssom.Padding
import web.cssom.pct
import web.cssom.px
import web.html.InputType

external interface OpenId4VpWorkbenchStepProps : Props {
    var draft: OpenId4VpRequestDraft
    var onChangeDraft: (OpenId4VpRequestDraft) -> Unit
    var docTypeRepository: DocumentTypeRepository
    var poolStatuses: List<BuiltInPoolStatus>
    var importedKeys: List<ImportedReaderKey>
    var ephemeralKeys: List<EphemeralReaderKey>
    var signerResolutions: Map<String, OpenId4VpClientIdResolution>
    var trustedAuthorityOptions: List<OpenId4VpTrustedAuthorityOption>
    var onOpenReaderKeys: () -> Unit
    var onBackToCatalog: () -> Unit
    var onImportInput: (rawInput: String) -> Unit
}

private val prettyDcqlJson = Json { prettyPrint = true }

private fun <V> reindexMapAfterCredRemoved(map: Map<String, V>, removedIdx: Int): Map<String, V> =
    buildMap {
        map.forEach { (k, v) ->
            val dashIdx = k.indexOf('-')
            val prefix = if (dashIdx >= 0) k.substring(0, dashIdx) else k
            val suffix = if (dashIdx >= 0) k.substring(dashIdx) else ""
            val cIdx = prefix.toIntOrNull()
            if (cIdx != null) {
                when {
                    cIdx < removedIdx -> put(k, v)
                    cIdx > removedIdx -> put("${cIdx - 1}$suffix", v)
                }
            } else {
                put(k, v)
            }
        }
    }

private fun reindexSetAfterCredRemoved(set: Set<String>, removedIdx: Int): Set<String> =
    reindexMapAfterCredRemoved(set.associateWith { Unit }, removedIdx).keys

val OpenId4VpWorkbenchStep: FC<OpenId4VpWorkbenchStepProps> = FC { props ->
    val draft = props.draft
    val zkSpecs = defaultVerifierZkSystemRepository().getAllZkSystemSpecs()
    val allDocTypes: List<DocumentType> = props.docTypeRepository.documentTypes

    var rawDcqlText by useState("")
    var rawDcqlError by useState("")
    var showImportDrawer by useState(false)
    var importInput by useState("")
    var importErr by useState("")

    // Per-card custom claim inputs keyed by credIndex
    var customNsInputs by useState<Map<String, String>>(emptyMap())
    var customElInputs by useState<Map<String, String>>(emptyMap())
    var customPathInputs by useState<Map<String, String>>(emptyMap())
    var newVctInputs by useState<Map<String, String>>(emptyMap())
    var expandedClaimValueEditors by useState<Set<String>>(emptySet())
    var claimValueTypeInputs by useState<Map<String, String>>(emptyMap())
    var claimValueTextInputs by useState<Map<String, String>>(emptyMap())
    var claimValueErrors by useState<Map<String, String>>(emptyMap())
    var expandedTrustedAuthCreds by useState<Set<String>>(emptySet())
    var customAkiInputs by useState<Map<String, String>>(emptyMap())
    var customAkiErrors by useState<Map<String, String>>(emptyMap())

    // Transaction Data quick builder state
    var txKind by useState("payment")
    var payPayee by useState("Multipaz Demo Store")
    var payCurrency by useState("USD")
    var payAmount by useState("42.50")
    var pingText by useState("Confirm authorization")
    var pingBlobHex by useState("010203")
    var customTxJson by useState("""{"type":"org.multipaz.transaction.ping","credential_ids":["mdl"],"string":"hello"}""")
    var txError by useState("")

    fun availableKeyOptions(): List<Pair<String, String>> = buildList {
        props.poolStatuses.forEach { st ->
            add("builtin:${st.profileId}" to "${st.displayName} (${st.cachedKeyCount}/6)")
        }
        props.ephemeralKeys.forEach { ek ->
            add(KeyRefs.auto(ek.id) to "[Self-Signed] ${ek.label}")
        }
        props.importedKeys.forEach { imp ->
            add(KeyRefs.imported(imp.id) to "[Imported] ${imp.label}")
        }
    }

    val isRawMode = draft.rawDcqlOverride != null
    val knownMdocTypes = allDocTypes.mapNotNull { it.mdocDocumentType }
    val knownJsonTypes = allDocTypes.mapNotNull { it.jsonDocumentType }

    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }

        // Workbench Header Bar
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 12.px
                padding = 14.px
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 10.px
            }
            button {
                css {
                    padding = Padding(6.px, 10.px)
                    borderRadius = 8.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    background = Color(VerifierColors.SLATE_800)
                    color = Color(VerifierColors.SLATE_300)
                    fontSize = 12.px
                    cursor = Cursor.pointer
                }
                onClick = { props.onBackToCatalog() }
                +"← Templates"
            }
            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                button {
                    css {
                        padding = Padding(6.px, 12.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { showImportDrawer = !showImportDrawer; importErr = "" }
                    +if (showImportDrawer) "Close Import" else "Import Request / DCQL"
                }
                button {
                    css {
                        padding = Padding(6.px, 12.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(if (isRawMode) VerifierColors.AMBER_500 else VerifierColors.SLATE_600))
                        background = Color(if (isRawMode) "#451a03" else VerifierColors.SLATE_800)
                        color = Color(if (isRawMode) VerifierColors.AMBER_400 else VerifierColors.SLATE_300)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        if (!isRawMode) {
                            val currentJson = try {
                                prettyDcqlJson.encodeToString(JsonObject.serializer(), draftToDcqlQuery(draft).toJson())
                            } catch (e: Exception) {
                                "{}"
                            }
                            rawDcqlText = currentJson
                            rawDcqlError = ""
                            props.onChangeDraft(draft.copy(rawDcqlOverride = currentJson))
                        } else {
                            // Try syncing raw JSON back into structured builder
                            try {
                                val parsedDcql = DcqlQuery.fromJsonString(rawDcqlText)
                                val converted = dcqlQueryToDraft(
                                    dcqlQuery = parsedDcql,
                                )
                                rawDcqlError = ""
                                props.onChangeDraft(
                                    draft.copy(
                                        credentials = converted.credentials,
                                        credentialSets = converted.credentialSets,
                                        rawDcqlOverride = null,
                                    )
                                )
                            } catch (e: Exception) {
                                // Allow reverting cleanly back to prior structured fields if raw had errors
                                rawDcqlError = ""
                                props.onChangeDraft(draft.copy(rawDcqlOverride = null))
                            }
                        }
                    }
                    +if (isRawMode) "Switch to Visual Builder" else "Edit Raw DCQL JSON"
                }
            }
        }

        if (showImportDrawer) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SKY_400))
                    borderRadius = 12.px
                    padding = 12.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 8.px
                }
                span {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                    +"Import DCQL JSON, Authorization Request JSON, compact Request Object JWT, or multisigned JWS JSON"
                }
                textarea {
                    value = importInput
                    onChange = { importInput = it.target.value; importErr = "" }
                    css {
                        width = 100.pct
                        minHeight = 90.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 8.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 12.px
                    }
                }
                if (importErr.isNotEmpty()) {
                    div { css { fontSize = 12.px; color = Color("#fca5a5") }; +importErr }
                }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                    button {
                        css {
                            padding = Padding(6.px, 12.px)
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
                                props.onImportInput(importInput)
                                showImportDrawer = false
                            } catch (e: Exception) {
                                importErr = e.message ?: e.toString()
                            }
                        }
                        +"Apply Imported Request"
                    }
                }
            }
        }

        // Request Signing & Client ID section
        renderSigningSection(
            draft = draft,
            keyOptions = availableKeyOptions(),
            signerResolutions = props.signerResolutions,
            onChangeDraft = props.onChangeDraft,
            onOpenReaderKeys = props.onOpenReaderKeys,
        )

        if (isRawMode) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                    borderRadius = 12.px
                    padding = 14.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 8.px
                }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                    span {
                        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.AMBER_400) }
                        +"Raw DCQL Query Override"
                    }
                    span {
                        css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                        +"Validated live via DcqlQuery.fromJsonString"
                    }
                }
                textarea {
                    value = rawDcqlText
                    onChange = { text ->
                        val v = text.target.value
                        rawDcqlText = v
                        try {
                            DcqlQuery.fromJsonString(v)
                            rawDcqlError = ""
                            props.onChangeDraft(draft.copy(rawDcqlOverride = v))
                        } catch (e: Exception) {
                            rawDcqlError = e.message ?: "Invalid DCQL JSON"
                            props.onChangeDraft(draft.copy(rawDcqlOverride = v))
                        }
                    }
                    css {
                        width = 100.pct
                        minHeight = 260.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 10.px
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 12.px
                    }
                }
                if (rawDcqlError.isNotEmpty()) {
                    div { css { fontSize = 12.px; color = Color("#fca5a5") }; +"DCQL error: $rawDcqlError" }
                }
            }
        } else {
            // Credential Queries
            if (draft.credentials.isEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.dashed, Color(VerifierColors.SLATE_700))
                        borderRadius = 12.px
                        padding = 16.px
                        color = Color(VerifierColors.SLATE_400)
                        fontSize = 12.px
                    }
                    +"No credentials configured yet. Add an ISO mdoc, ISO mdoc ZKP, or SD-JWT VC credential below to build a DCQL query."
                }
            }
            draft.credentials.forEachIndexed { idx, cred ->
                val matchingMdocType = knownMdocTypes.find { it.docType == cred.docType }
                val matchingJsonType = knownJsonTypes.find { it.vct in cred.vctValues }
                val isMdocCred = cred.format != OpenId4VpCredentialFormat.DC_SD_JWT
                val credSlotKey = "$idx"
                fun updateCred(nextCred: OpenId4VpCredentialQueryDraft) {
                    val updated = draft.credentials.toMutableList()
                    updated[idx] = nextCred
                    props.onChangeDraft(draft.copy(credentials = updated))
                }
                fun updateClaims(nextClaims: List<OpenId4VpClaimDraft>) {
                    updateCred(
                        cred.copy(
                            claims = nextClaims,
                            claimSets = pruneClaimSetsForClaims(nextClaims, cred.claimSets, isMdoc = isMdocCred),
                        )
                    )
                }
                div {
                    key = "cred-$idx"
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 12.px
                        padding = 14.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 12.px
                    }

                    // Card top row
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                            span {
                                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                                +"Credential #${idx + 1}"
                            }
                            input {
                                type = "text".unsafeCast<InputType>()
                                value = cred.id
                                placeholder = "Query ID"
                                onChange = { ev ->
                                    val oldId = cred.id.trim()
                                    val newRawId = ev.target.value
                                    val newId = newRawId.trim()
                                    val updated = draft.credentials.toMutableList()
                                    updated[idx] = cred.copy(id = newRawId)
                                    val oldUnique = oldId.isNotEmpty() &&
                                        draft.credentials.count { it.id.trim() == oldId } == 1
                                    if (oldUnique && newId.isNotEmpty() && oldId != newId) {
                                        val nextSets = renameCredentialIdInCredentialSets(
                                            credentialSets = draft.credentialSets,
                                            oldId = oldId,
                                            newId = newId,
                                        )
                                        val nextTx = renameCredentialIdInTransactionData(
                                            transactionData = draft.transactionData,
                                            oldId = oldId,
                                            newId = newId,
                                        )
                                        props.onChangeDraft(
                                            draft.copy(
                                                credentials = updated,
                                                credentialSets = nextSets,
                                                transactionData = nextTx,
                                            )
                                        )
                                    } else {
                                        props.onChangeDraft(draft.copy(credentials = updated))
                                    }
                                }
                                css {
                                    width = 130.px
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 6.px
                                    padding = Padding(5.px, 8.px)
                                    color = Color(VerifierColors.SLATE_100)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 12.px
                                }
                            }
                            select {
                                value = cred.format.name
                                onChange = { ev ->
                                    val newFmt = OpenId4VpCredentialFormat.valueOf(ev.target.value)
                                    val updated = draft.credentials.toMutableList()
                                    updated[idx] = cred.copy(
                                        format = newFmt,
                                        zkSystemSpecIds = if (newFmt == OpenId4VpCredentialFormat.MSO_MDOC_ZK && cred.zkSystemSpecIds.isEmpty()) {
                                            zkSpecs.take(1).map { it.id }
                                        } else {
                                            cred.zkSystemSpecIds
                                        },
                                    )
                                    props.onChangeDraft(draft.copy(credentials = updated))
                                }
                                css {
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 6.px
                                    padding = Padding(5.px, 8.px)
                                    color = Color(VerifierColors.SLATE_100)
                                    fontSize = 12.px
                                }
                                OpenId4VpCredentialFormat.entries.forEach { fmt ->
                                    option {
                                        value = fmt.name
                                        +"${fmt.label} (${fmt.wireValue})"
                                    }
                                }
                            }
                        }
                        button {
                            css {
                                padding = Padding(4.px, 10.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                                background = Color("#450a0a")
                                color = Color("#fca5a5")
                                fontSize = 11.px
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val remainingCreds = draft.credentials.filterIndexed { i, _ -> i != idx }
                                val prunedSets = pruneCredentialSetsForCredentials(remainingCreds, draft.credentialSets)
                                customNsInputs = reindexMapAfterCredRemoved(customNsInputs, idx)
                                customElInputs = reindexMapAfterCredRemoved(customElInputs, idx)
                                customPathInputs = reindexMapAfterCredRemoved(customPathInputs, idx)
                                newVctInputs = reindexMapAfterCredRemoved(newVctInputs, idx)
                                expandedClaimValueEditors = reindexSetAfterCredRemoved(expandedClaimValueEditors, idx)
                                claimValueTypeInputs = reindexMapAfterCredRemoved(claimValueTypeInputs, idx)
                                claimValueTextInputs = reindexMapAfterCredRemoved(claimValueTextInputs, idx)
                                claimValueErrors = reindexMapAfterCredRemoved(claimValueErrors, idx)
                                expandedTrustedAuthCreds = reindexSetAfterCredRemoved(expandedTrustedAuthCreds, idx)
                                customAkiInputs = reindexMapAfterCredRemoved(customAkiInputs, idx)
                                customAkiErrors = reindexMapAfterCredRemoved(customAkiErrors, idx)
                                props.onChangeDraft(
                                    draft.copy(
                                        credentials = remainingCreds,
                                        credentialSets = prunedSets,
                                    )
                                )
                            }
                            +"Remove"
                        }
                    }

                    // Key-binding & multiple flags
                    div {
                        css { display = Display.flex; gap = 16.px; flexWrap = FlexWrap.wrap }
                        label {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = cred.keyBindingRequired
                                onChange = { ev ->
                                    val updated = draft.credentials.toMutableList()
                                    updated[idx] = cred.copy(keyBindingRequired = ev.target.checked)
                                    props.onChangeDraft(draft.copy(credentials = updated))
                                }
                            }
                            +"Key-Bound (require_cryptographic_holder_binding)"
                        }
                        label {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = cred.multiple
                                onChange = { ev ->
                                    val updated = draft.credentials.toMutableList()
                                    updated[idx] = cred.copy(multiple = ev.target.checked)
                                    props.onChangeDraft(draft.copy(credentials = updated))
                                }
                            }
                            +"Allow Multiple Presentations (multiple)"
                        }
                    }

                    // Format-specific meta & claims editor
                    when (cred.format) {
                        OpenId4VpCredentialFormat.MSO_MDOC, OpenId4VpCredentialFormat.MSO_MDOC_ZK -> {
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                                div {
                                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                    span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }; +"docType:" }
                                    select {
                                        value = when {
                                            cred.docType.isBlank() -> ""
                                            knownMdocTypes.any { it.docType == cred.docType } -> cred.docType
                                            else -> "__custom__"
                                        }
                                        onChange = { ev ->
                                            if (ev.target.value != "__custom__") {
                                                val updated = draft.credentials.toMutableList()
                                                updated[idx] = cred.copy(docType = ev.target.value)
                                                props.onChangeDraft(draft.copy(credentials = updated))
                                            }
                                        }
                                        css {
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(5.px, 8.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 12.px
                                        }
                                        option { value = ""; +"Select known docType..." }
                                        knownMdocTypes.forEach { mdt ->
                                            option { value = mdt.docType; +mdt.docType }
                                        }
                                        option { value = "__custom__"; +"Custom docType..." }
                                    }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        value = cred.docType
                                        placeholder = "Enter docType (e.g. org.iso.18013.5.1.mDL)"
                                        onChange = { ev ->
                                            val updated = draft.credentials.toMutableList()
                                            updated[idx] = cred.copy(docType = ev.target.value)
                                            props.onChangeDraft(draft.copy(credentials = updated))
                                        }
                                        css {
                                            flexGrow = web.cssom.number(1.0)
                                            minWidth = 220.px
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(5.px, 8.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                        }
                                    }
                                }

                                if (cred.format == OpenId4VpCredentialFormat.MSO_MDOC_ZK && zkSpecs.isNotEmpty()) {
                                    div {
                                        css {
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                            borderRadius = 8.px
                                            padding = 8.px
                                            display = Display.flex
                                            flexDirection = FlexDirection.column
                                            gap = 6.px
                                        }
                                        span {
                                            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                                            +"Allowed Longfellow ZKP Circuits (zk_system_type)"
                                        }
                                        div {
                                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                                            zkSpecs.forEach { spec ->
                                                val checkedSpec = spec.id in cred.zkSystemSpecIds
                                                label {
                                                    key = spec.id
                                                    css {
                                                        display = Display.flex
                                                        alignItems = AlignItems.center
                                                        gap = 5.px
                                                        padding = Padding(3.px, 8.px)
                                                        borderRadius = 6.px
                                                        border = Border(1.px, LineStyle.solid, Color(if (checkedSpec) VerifierColors.VIOLET_400 else VerifierColors.SLATE_700))
                                                        fontSize = 11.px
                                                        color = Color(VerifierColors.SLATE_300)
                                                        cursor = Cursor.pointer
                                                    }
                                                    input {
                                                        type = "checkbox".unsafeCast<InputType>()
                                                        checked = checkedSpec
                                                        onChange = { ev ->
                                                            val nextIds = if (ev.target.checked) {
                                                                (cred.zkSystemSpecIds + spec.id).distinct()
                                                            } else {
                                                                cred.zkSystemSpecIds - spec.id
                                                            }
                                                            val updated = draft.credentials.toMutableList()
                                                            updated[idx] = cred.copy(zkSystemSpecIds = nextIds)
                                                            props.onChangeDraft(draft.copy(credentials = updated))
                                                        }
                                                    }
                                                    +spec.id
                                                }
                                            }
                                        }
                                    }
                                }

                                // Known mdoc element chips per namespace
                                matchingMdocType?.namespaces?.values?.forEach { ns ->
                                    div {
                                        key = ns.namespace
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                        span {
                                            css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                                            +ns.namespace
                                        }
                                        div {
                                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                            ns.dataElements.values.forEach { de ->
                                                val elemId = de.attribute.identifier
                                                val existing = cred.claims.find { it.path == listOf(ns.namespace, elemId) }
                                                val selected = existing != null
                                                button {
                                                    key = "${ns.namespace}.$elemId"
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
                                                        val nextClaims = if (selected) {
                                                            cred.claims.filterNot { it.path == listOf(ns.namespace, elemId) }
                                                        } else {
                                                            cred.claims + OpenId4VpClaimDraft(
                                                                id = uniqueOpenId4VpClaimId(elemId, cred.claims, isMdoc = isMdocCred),
                                                                path = listOf(ns.namespace, elemId),
                                                            )
                                                        }
                                                        updateClaims(nextClaims)
                                                    }
                                                    +if (selected) "✓ $elemId" else elemId
                                                }
                                            }
                                        }
                                    }
                                }

                                // Selected claims with editable IDs, optional values filters, intent_to_retain
                                renderSelectedClaimsList(
                                    credUiKey = credSlotKey,
                                    claims = cred.claims,
                                    claimSets = cred.claimSets,
                                    isMdoc = true,
                                    expandedClaimValueEditors = expandedClaimValueEditors,
                                    onToggleClaimValueEditor = { key ->
                                        expandedClaimValueEditors = if (key in expandedClaimValueEditors) {
                                            expandedClaimValueEditors - key
                                        } else {
                                            expandedClaimValueEditors + key
                                        }
                                    },
                                    claimValueTypeInputs = claimValueTypeInputs,
                                    onChangeClaimValueType = { key, t ->
                                        claimValueTypeInputs = claimValueTypeInputs + (key to t)
                                        claimValueTextInputs = claimValueTextInputs + (key to if (t == "boolean") "true" else "")
                                        claimValueErrors = claimValueErrors - key
                                    },
                                    claimValueTextInputs = claimValueTextInputs,
                                    onChangeClaimValueText = { key, txt ->
                                        claimValueTextInputs = claimValueTextInputs + (key to txt)
                                        claimValueErrors = claimValueErrors - key
                                    },
                                    claimValueErrors = claimValueErrors,
                                    onChangeClaimValueError = { key, err ->
                                        claimValueErrors = if (err == null) claimValueErrors - key else claimValueErrors + (key to err)
                                    },
                                    onUpdateClaims = { nextClaims, nextSets ->
                                        updateCred(cred.copy(claims = nextClaims, claimSets = nextSets))
                                    },
                                )

                                div {
                                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                    val keyId = credSlotKey
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Custom namespace"
                                        value = customNsInputs[keyId] ?: cred.docType
                                        onChange = { ev -> customNsInputs = customNsInputs + (keyId to ev.target.value) }
                                        css {
                                            width = 200.px
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(4.px, 8.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 11.px
                                        }
                                    }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Element identifier"
                                        value = customElInputs[keyId] ?: ""
                                        onChange = { ev -> customElInputs = customElInputs + (keyId to ev.target.value) }
                                        css {
                                            width = 160.px
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(4.px, 8.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 11.px
                                        }
                                    }
                                    button {
                                        css {
                                            padding = Padding(4.px, 10.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_800)
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            val ns = (customNsInputs[keyId] ?: cred.docType).trim()
                                            val el = (customElInputs[keyId] ?: "").trim()
                                            if (ns.isNotEmpty() && el.isNotEmpty()) {
                                                updateClaims(
                                                    cred.claims + OpenId4VpClaimDraft(
                                                        id = uniqueOpenId4VpClaimId(el, cred.claims, isMdoc = isMdocCred),
                                                        path = listOf(ns, el),
                                                    )
                                                )
                                                customElInputs = customElInputs + (keyId to "")
                                            }
                                        }
                                        +"+ Add mdoc Claim"
                                    }
                                }
                            }
                        }

                        OpenId4VpCredentialFormat.DC_SD_JWT -> {
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                                div {
                                    css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                    span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }; +"vct_values:" }
                                    if (cred.vctValues.isEmpty()) {
                                        span {
                                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                            +"None selected yet"
                                        }
                                    }
                                    cred.vctValues.forEachIndexed { vIdx, vct ->
                                        div {
                                            key = "vct-$vIdx-$vct"
                                            css {
                                                display = Display.flex
                                                alignItems = AlignItems.center
                                                gap = 4.px
                                                background = Color("#1e3a8a")
                                                color = Color("#dbeafe")
                                                padding = Padding(3.px, 8.px)
                                                borderRadius = 6.px
                                                fontSize = 11.px
                                                fontFamily = FontFamily.monospace
                                            }
                                            +vct
                                            button {
                                                css {
                                                    background = Color("transparent")
                                                    border = None.none
                                                    color = Color("#93c5fd")
                                                    cursor = Cursor.pointer
                                                    padding = 0.px
                                                }
                                                onClick = {
                                                    val updated = draft.credentials.toMutableList()
                                                    updated[idx] = cred.copy(
                                                        vctValues = cred.vctValues.filterIndexed { i, _ -> i != vIdx }
                                                    )
                                                    props.onChangeDraft(draft.copy(credentials = updated))
                                                }
                                                +"×"
                                            }
                                        }
                                    }
                                    select {
                                        value = ""
                                        onChange = { ev ->
                                            val chosen = ev.target.value
                                            if (chosen.isNotEmpty() && chosen !in cred.vctValues) {
                                                val updated = draft.credentials.toMutableList()
                                                updated[idx] = cred.copy(vctValues = cred.vctValues + chosen)
                                                props.onChangeDraft(draft.copy(credentials = updated))
                                            }
                                        }
                                        css {
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(4.px, 8.px)
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 11.px
                                        }
                                        option { value = ""; +"+ Preset VCT..." }
                                        knownJsonTypes.forEach { jdt ->
                                            option { value = jdt.vct; +jdt.vct }
                                        }
                                    }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Add custom VCT"
                                        value = newVctInputs[credSlotKey] ?: ""
                                        onChange = { ev -> newVctInputs = newVctInputs + (credSlotKey to ev.target.value) }
                                        css {
                                            width = 180.px
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(4.px, 8.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 11.px
                                        }
                                    }
                                    button {
                                        css {
                                            padding = Padding(4.px, 10.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_800)
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            val v = (newVctInputs[credSlotKey] ?: "").trim()
                                            if (v.isNotEmpty() && v !in cred.vctValues) {
                                                val updated = draft.credentials.toMutableList()
                                                updated[idx] = cred.copy(vctValues = cred.vctValues + v)
                                                props.onChangeDraft(draft.copy(credentials = updated))
                                                newVctInputs = newVctInputs + (credSlotKey to "")
                                            }
                                        }
                                        +"Add VCT"
                                    }
                                }

                                // Known JSON claim chips
                                if (matchingJsonType != null) {
                                    val allPaths = collectJsonClaimPaths(matchingJsonType.claims.values)
                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                        allPaths.forEach { path ->
                                            val labelText = path.joinToString(".")
                                            val selected = cred.claims.any { it.path == path }
                                            button {
                                                key = labelText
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
                                                    val nextClaims = if (selected) {
                                                        cred.claims.filterNot { it.path == path }
                                                    } else {
                                                        cred.claims + OpenId4VpClaimDraft(
                                                            id = uniqueOpenId4VpClaimId(labelText.replace(".", "_"), cred.claims, isMdoc = isMdocCred),
                                                            path = path,
                                                        )
                                                    }
                                                    updateClaims(nextClaims)
                                                }
                                                +if (selected) "✓ $labelText" else labelText
                                            }
                                        }
                                    }
                                }

                                renderSelectedClaimsList(
                                    credUiKey = credSlotKey,
                                    claims = cred.claims,
                                    claimSets = cred.claimSets,
                                    isMdoc = false,
                                    expandedClaimValueEditors = expandedClaimValueEditors,
                                    onToggleClaimValueEditor = { key ->
                                        expandedClaimValueEditors = if (key in expandedClaimValueEditors) {
                                            expandedClaimValueEditors - key
                                        } else {
                                            expandedClaimValueEditors + key
                                        }
                                    },
                                    claimValueTypeInputs = claimValueTypeInputs,
                                    onChangeClaimValueType = { key, t ->
                                        claimValueTypeInputs = claimValueTypeInputs + (key to t)
                                        claimValueTextInputs = claimValueTextInputs + (key to if (t == "boolean") "true" else "")
                                        claimValueErrors = claimValueErrors - key
                                    },
                                    claimValueTextInputs = claimValueTextInputs,
                                    onChangeClaimValueText = { key, txt ->
                                        claimValueTextInputs = claimValueTextInputs + (key to txt)
                                        claimValueErrors = claimValueErrors - key
                                    },
                                    claimValueErrors = claimValueErrors,
                                    onChangeClaimValueError = { key, err ->
                                        claimValueErrors = if (err == null) claimValueErrors - key else claimValueErrors + (key to err)
                                    },
                                    onUpdateClaims = { nextClaims, nextSets ->
                                        updateCred(cred.copy(claims = nextClaims, claimSets = nextSets))
                                    },
                                )

                                div {
                                    css { display = Display.flex; gap = 6.px }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Custom claim path (dot-separated, e.g. address.locality)"
                                        value = customPathInputs[credSlotKey] ?: ""
                                        onChange = { ev -> customPathInputs = customPathInputs + (credSlotKey to ev.target.value) }
                                        css {
                                            flexGrow = web.cssom.number(1.0)
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(4.px, 8.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 11.px
                                        }
                                    }
                                    button {
                                        css {
                                            padding = Padding(4.px, 10.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_800)
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            val segs = (customPathInputs[credSlotKey] ?: "")
                                                .split('.')
                                                .map { it.trim() }
                                                .filter { it.isNotEmpty() }
                                            if (segs.isNotEmpty()) {
                                                updateClaims(
                                                    cred.claims + OpenId4VpClaimDraft(
                                                        id = uniqueOpenId4VpClaimId(segs.joinToString("_"), cred.claims, isMdoc = isMdocCred),
                                                        path = segs,
                                                    )
                                                )
                                                customPathInputs = customPathInputs + (credSlotKey to "")
                                            }
                                        }
                                        +"+ Add JSON Claim"
                                    }
                                }
                            }
                        }
                    }

                    renderClaimSetsSection(
                        cred = cred,
                        onUpdateCred = { nextCred -> updateCred(nextCred) },
                    )

                    renderTrustedAuthoritiesSection(
                        cred = cred,
                        expanded = credSlotKey in expandedTrustedAuthCreds,
                        onToggleExpanded = {
                            expandedTrustedAuthCreds = if (credSlotKey in expandedTrustedAuthCreds) {
                                expandedTrustedAuthCreds - credSlotKey
                            } else {
                                expandedTrustedAuthCreds + credSlotKey
                            }
                        },
                        trustedAuthorityOptions = props.trustedAuthorityOptions,
                        customAkiInput = customAkiInputs[credSlotKey] ?: "",
                        onChangeCustomAkiInput = { v ->
                            customAkiInputs = customAkiInputs + (credSlotKey to v)
                            customAkiErrors = customAkiErrors - credSlotKey
                        },
                        customAkiError = customAkiErrors[credSlotKey],
                        onChangeCustomAkiError = { err ->
                            customAkiErrors = if (err == null) {
                                customAkiErrors - credSlotKey
                            } else {
                                customAkiErrors + (credSlotKey to err)
                            }
                        },
                        onUpdateCred = { nextCred -> updateCred(nextCred) },
                    )
                }
            }

            // Add Credential buttons
            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                OpenId4VpCredentialFormat.entries.forEach { fmt ->
                    button {
                        key = fmt.name
                        css {
                            padding = Padding(7.px, 12.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_900)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            val existingIds = draft.credentials.map { it.id }.toSet()
                            fun nextUniqueCredId(prefix: String): String {
                                var n = 1
                                while ("${prefix}_$n" in existingIds) n++
                                return "${prefix}_$n"
                            }
                            val newCred = when (fmt) {
                                OpenId4VpCredentialFormat.MSO_MDOC -> OpenId4VpCredentialQueryDraft(
                                    id = nextUniqueCredId("cred"),
                                    format = fmt,
                                    docType = "",
                                    claims = emptyList(),
                                )
                                OpenId4VpCredentialFormat.MSO_MDOC_ZK -> OpenId4VpCredentialQueryDraft(
                                    id = nextUniqueCredId("cred_zk"),
                                    format = fmt,
                                    docType = "",
                                    zkSystemSpecIds = emptyList(),
                                    claims = emptyList(),
                                )
                                OpenId4VpCredentialFormat.DC_SD_JWT -> OpenId4VpCredentialQueryDraft(
                                    id = nextUniqueCredId("sdjwt"),
                                    format = fmt,
                                    vctValues = emptyList(),
                                    claims = emptyList(),
                                )
                            }
                            props.onChangeDraft(draft.copy(credentials = draft.credentials + newCred))
                        }
                        +"+ Add ${fmt.label}"
                    }
                }
            }

            // Credential Sets (AND / OR rules)
            renderCredentialSetsSection(draft, allDocTypes, props.onChangeDraft)

            // Transaction Data Builder
            renderTransactionDataSection(
                draft = draft,
                txKind = txKind,
                onChangeTxKind = { txKind = it },
                payPayee = payPayee,
                onChangePayPayee = { payPayee = it },
                payCurrency = payCurrency,
                onChangePayCurrency = { payCurrency = it },
                payAmount = payAmount,
                onChangePayAmount = { payAmount = it },
                pingText = pingText,
                onChangePingText = { pingText = it },
                pingBlobHex = pingBlobHex,
                onChangePingBlobHex = { pingBlobHex = it },
                customTxJson = customTxJson,
                onChangeCustomTxJson = { customTxJson = it },
                txError = txError,
                onChangeTxError = { txError = it },
                onChangeDraft = props.onChangeDraft,
            )
        }
    }
}

private fun collectJsonClaimPaths(attributes: Collection<DocumentAttribute>): List<List<String>> = buildList {
    attributes.forEach { attr ->
        add(listOf(attr.identifier))
        attr.embeddedAttributes.forEach { child ->
            add(listOf(attr.identifier, child.identifier))
        }
    }
}

private fun ChildrenBuilder.renderSelectedClaimsList(
    credUiKey: String,
    claims: List<OpenId4VpClaimDraft>,
    claimSets: List<List<String>>,
    isMdoc: Boolean,
    expandedClaimValueEditors: Set<String>,
    onToggleClaimValueEditor: (String) -> Unit,
    claimValueTypeInputs: Map<String, String>,
    onChangeClaimValueType: (String, String) -> Unit,
    claimValueTextInputs: Map<String, String>,
    onChangeClaimValueText: (String, String) -> Unit,
    claimValueErrors: Map<String, String>,
    onChangeClaimValueError: (String, String?) -> Unit,
    onUpdateClaims: (List<OpenId4VpClaimDraft>, List<List<String>>) -> Unit,
) {
    if (claims.isEmpty()) return
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
        claims.forEachIndexed { idx, claim ->
            val valEditorKey = "$credUiKey-$idx"
            val isValExpanded = valEditorKey in expandedClaimValueEditors
            val valType = claimValueTypeInputs[valEditorKey] ?: "string"
            val valText = claimValueTextInputs[valEditorKey]
                ?: if (valType == "boolean") "true" else ""
            val valError = claimValueErrors[valEditorKey]

            div {
                key = "$idx-${claim.path.joinToString(".")}"
                css {
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = Padding(4.px, 8.px)
                    fontSize = 11.px
                }
                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        gap = 8.px
                        flexWrap = FlexWrap.wrap
                    }
                    span {
                        css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                        +claim.path.joinToString(" / ")
                    }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px }
                            span {
                                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                                +"id:"
                            }
                            input {
                                type = "text".unsafeCast<InputType>()
                                value = claim.id
                                placeholder = defaultOpenId4VpClaimId(claim.path, isMdoc, idx)
                                title = "DCQL claim identifier used by claim_sets"
                                onChange = { ev ->
                                    val oldEffective = effectiveOpenId4VpClaimId(claim, idx, isMdoc = isMdoc)
                                    val nextClaims = claims.toMutableList()
                                    val updatedClaim = claim.copy(id = ev.target.value)
                                    nextClaims[idx] = updatedClaim
                                    val newEffective = effectiveOpenId4VpClaimId(updatedClaim, idx, isMdoc = isMdoc)
                                    val oldUnique = claims.indices.count { i ->
                                        effectiveOpenId4VpClaimId(claims[i], i, isMdoc = isMdoc) == oldEffective
                                    } == 1
                                    val nextSets = if (oldUnique && newEffective.isNotBlank()) {
                                        renameClaimIdInClaimSets(claimSets, oldEffective, newEffective)
                                    } else {
                                        claimSets
                                    }
                                    onUpdateClaims(nextClaims, nextSets)
                                }
                                css {
                                    width = 115.px
                                    background = Color(VerifierColors.SLATE_900)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 5.px
                                    padding = Padding(2.px, 6.px)
                                    color = Color(VerifierColors.SLATE_100)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                }
                            }
                        }
                        button {
                            title = "Configure DCQL claims[].values matching constraints"
                            css {
                                padding = Padding(2.px, 7.px)
                                borderRadius = 5.px
                                border = Border(
                                    1.px,
                                    LineStyle.solid,
                                    Color(if (claim.values.isNotEmpty() || isValExpanded) VerifierColors.SKY_400 else VerifierColors.SLATE_700),
                                )
                                background = Color(if (claim.values.isNotEmpty()) "#0c4a6e" else VerifierColors.SLATE_900)
                                color = Color(if (claim.values.isNotEmpty() || isValExpanded) "#e0f2fe" else VerifierColors.SLATE_300)
                                fontSize = 10.px
                                cursor = Cursor.pointer
                            }
                            onClick = { onToggleClaimValueEditor(valEditorKey) }
                            +if (claim.values.isEmpty()) "+ Values" else "Values (${claim.values.size})"
                        }
                        if (isMdoc) {
                            label {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px; color = Color(VerifierColors.SLATE_400); cursor = Cursor.pointer }
                                input {
                                    type = "checkbox".unsafeCast<InputType>()
                                    checked = claim.intentToRetain
                                    onChange = { ev ->
                                        val next = claims.toMutableList()
                                        next[idx] = claim.copy(intentToRetain = ev.target.checked)
                                        onUpdateClaims(next, claimSets)
                                    }
                                }
                                +"intent_to_retain"
                            }
                        }
                        button {
                            css {
                                background = Color("transparent")
                                border = None.none
                                color = Color("#fca5a5")
                                cursor = Cursor.pointer
                                fontSize = 12.px
                            }
                            onClick = {
                                val next = claims.filterIndexed { i, _ -> i != idx }
                                onUpdateClaims(next, pruneClaimSetsForClaims(next, claimSets, isMdoc = isMdoc))
                            }
                            +"×"
                        }
                    }
                }

                if (isValExpanded || claim.values.isNotEmpty()) {
                    div {
                        css {
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 5.px
                            paddingTop = 4.px
                            borderTop = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                            span {
                                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                                +"values:"
                            }
                            claim.values.forEachIndexed { vIdx, valPrim ->
                                span {
                                    key = "val-$vIdx-${valPrim.content}"
                                    css {
                                        display = Display.flex
                                        alignItems = AlignItems.center
                                        gap = 4.px
                                        background = Color("#1e3a8a")
                                        color = Color("#dbeafe")
                                        padding = Padding(2.px, 7.px)
                                        borderRadius = 5.px
                                        fontFamily = FontFamily.monospace
                                        fontSize = 10.px
                                    }
                                    +formatClaimFilterValue(valPrim)
                                    button {
                                        title = "Remove claim filter value"
                                        css {
                                            background = Color("transparent")
                                            border = None.none
                                            color = Color("#93c5fd")
                                            cursor = Cursor.pointer
                                            padding = 0.px
                                            fontSize = 11.px
                                        }
                                        onClick = {
                                            val nextClaims = claims.toMutableList()
                                            nextClaims[idx] = claim.copy(
                                                values = claim.values.filterIndexed { i, _ -> i != vIdx }
                                            )
                                            onUpdateClaims(nextClaims, claimSets)
                                        }
                                        +"×"
                                    }
                                }
                            }
                        }
                        if (isValExpanded) {
                            div {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                                select {
                                    title = "Claim filter value type"
                                    value = valType
                                    onChange = { ev -> onChangeClaimValueType(valEditorKey, ev.target.value) }
                                    css {
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        borderRadius = 5.px
                                        padding = Padding(3.px, 6.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 10.px
                                    }
                                    option { value = "string"; +"String" }
                                    option { value = "boolean"; +"Boolean" }
                                    option { value = "number"; +"Number" }
                                }
                                if (valType == "boolean") {
                                    select {
                                        title = "Claim filter boolean value"
                                        value = if (valText == "false") "false" else "true"
                                        onChange = { ev -> onChangeClaimValueText(valEditorKey, ev.target.value) }
                                        css {
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 5.px
                                            padding = Padding(3.px, 6.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 10.px
                                        }
                                        option { value = "true"; +"true" }
                                        option { value = "false"; +"false" }
                                    }
                                } else {
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        title = "Claim filter value"
                                        placeholder = if (valType == "number") "Number value (e.g. 18)" else "String value (e.g. US)"
                                        value = valText
                                        onChange = { ev -> onChangeClaimValueText(valEditorKey, ev.target.value) }
                                        css {
                                            width = 160.px
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 5.px
                                            padding = Padding(3.px, 6.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 10.px
                                        }
                                    }
                                }
                                button {
                                    css {
                                        padding = Padding(3.px, 8.px)
                                        borderRadius = 5.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        background = Color(VerifierColors.SLATE_800)
                                        color = Color(VerifierColors.SKY_400)
                                        fontSize = 10.px
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        try {
                                            val parsedPrim = parseOpenId4VpClaimValue(valText, valType)
                                            if (parsedPrim in claim.values) {
                                                onChangeClaimValueError(valEditorKey, "Value is already in filter list.")
                                            } else if (claim.values.size >= MAX_OPENID4VP_CLAIM_FILTER_VALUES) {
                                                onChangeClaimValueError(valEditorKey, "At most $MAX_OPENID4VP_CLAIM_FILTER_VALUES values are allowed.")
                                            } else {
                                                val nextClaims = claims.toMutableList()
                                                nextClaims[idx] = claim.copy(values = claim.values + parsedPrim)
                                                onChangeClaimValueError(valEditorKey, null)
                                                onChangeClaimValueText(valEditorKey, if (valType == "boolean") "true" else "")
                                                onUpdateClaims(nextClaims, claimSets)
                                            }
                                        } catch (e: Exception) {
                                            onChangeClaimValueError(valEditorKey, e.message ?: "Invalid claim value")
                                        }
                                    }
                                    +"+ Add Value"
                                }
                            }
                            if (!valError.isNullOrBlank()) {
                                span {
                                    css { fontSize = 10.px; color = Color("#fca5a5") }
                                    +valError
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderClaimSetsSection(
    cred: OpenId4VpCredentialQueryDraft,
    onUpdateCred: (OpenId4VpCredentialQueryDraft) -> Unit,
) {
    val isMdoc = cred.format != OpenId4VpCredentialFormat.DC_SD_JWT
    val claimIdsInOrder = cred.claims.mapIndexed { i, c -> effectiveOpenId4VpClaimId(c, i, isMdoc = isMdoc) }
    val validClaimIdSet = claimIdsInOrder.toSet()

    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 10.px
            padding = 10.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 8.px
        }
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                +"Claim Sets (claim_sets — Alternative Combinations)"
            }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px }
                if (cred.claimSets.isNotEmpty()) {
                    button {
                        css {
                            padding = Padding(3.px, 8.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                            background = Color("#450a0a")
                            color = Color("#fca5a5")
                            fontSize = 11.px
                            cursor = Cursor.pointer
                        }
                        onClick = { onUpdateCred(cred.copy(claimSets = emptyList())) }
                        +"Clear"
                    }
                }
                button {
                    disabled = cred.claims.isEmpty()
                    css {
                        padding = Padding(4.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(if (cred.claims.isEmpty()) VerifierColors.SLATE_600 else VerifierColors.VIOLET_400)
                        fontSize = 11.px
                        cursor = if (cred.claims.isEmpty()) Cursor.notAllowed else Cursor.pointer
                    }
                    onClick = {
                        val normalizedClaims = ensureUniqueClaimIds(cred.claims, isMdoc = isMdoc)
                        val claimIds = normalizedClaims.mapIndexed { i, c -> effectiveOpenId4VpClaimId(c, i, isMdoc = isMdoc) }
                        if (claimIds.isNotEmpty()) {
                            val newSet = if (cred.claimSets.isEmpty()) {
                                claimIds
                            } else {
                                val distinctSingle = claimIds.firstOrNull { cid ->
                                    cred.claimSets.none { it == listOf(cid) }
                                }
                                listOf(distinctSingle ?: claimIds.first())
                            }
                            onUpdateCred(
                                cred.copy(
                                    claims = normalizedClaims,
                                    claimSets = cred.claimSets + listOf(newSet),
                                )
                            )
                        }
                    }
                    +"+ Add Claim Set"
                }
            }
        }

        if (cred.claimSets.isEmpty()) {
            span {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                if (cred.claims.isEmpty()) {
                    +"Select at least one claim above before configuring claim_sets."
                } else {
                    +"None configured (all listed claims are required together). Add claim sets to specify ordered alternative claim combinations."
                }
            }
        } else {
            cred.claimSets.forEachIndexed { csIdx, setIds ->
                div {
                    key = "cset-$csIdx"
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 8.px
                        padding = 8.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 6.px
                    }
                    div {
                        css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                            span {
                                css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                +"Option #${csIdx + 1}"
                            }
                            if (csIdx == 0 && cred.claimSets.size > 1) {
                                badgeChip("Preferred", "#4c1d95", VerifierColors.VIOLET_400)
                            }
                            span {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                +"(${setIds.size} claim${if (setIds.size == 1) "" else "s"})"
                            }
                        }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px }
                            if (cred.claimSets.size > 1) {
                                button {
                                    disabled = csIdx == 0
                                    title = "Move option up"
                                    css {
                                        padding = Padding(2.px, 6.px)
                                        borderRadius = 4.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        background = Color(VerifierColors.SLATE_950)
                                        color = Color(if (csIdx == 0) VerifierColors.SLATE_600 else VerifierColors.SLATE_300)
                                        fontSize = 11.px
                                        cursor = if (csIdx == 0) Cursor.notAllowed else Cursor.pointer
                                    }
                                    onClick = {
                                        if (csIdx > 0) {
                                            val nextSets = cred.claimSets.toMutableList()
                                            val tmp = nextSets[csIdx - 1]
                                            nextSets[csIdx - 1] = nextSets[csIdx]
                                            nextSets[csIdx] = tmp
                                            onUpdateCred(cred.copy(claimSets = nextSets))
                                        }
                                    }
                                    +"↑"
                                }
                                button {
                                    disabled = csIdx == cred.claimSets.lastIndex
                                    title = "Move option down"
                                    css {
                                        padding = Padding(2.px, 6.px)
                                        borderRadius = 4.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        background = Color(VerifierColors.SLATE_950)
                                        color = Color(if (csIdx == cred.claimSets.lastIndex) VerifierColors.SLATE_600 else VerifierColors.SLATE_300)
                                        fontSize = 11.px
                                        cursor = if (csIdx == cred.claimSets.lastIndex) Cursor.notAllowed else Cursor.pointer
                                    }
                                    onClick = {
                                        if (csIdx < cred.claimSets.lastIndex) {
                                            val nextSets = cred.claimSets.toMutableList()
                                            val tmp = nextSets[csIdx + 1]
                                            nextSets[csIdx + 1] = nextSets[csIdx]
                                            nextSets[csIdx] = tmp
                                            onUpdateCred(cred.copy(claimSets = nextSets))
                                        }
                                    }
                                    +"↓"
                                }
                            }
                            button {
                                css {
                                    background = Color("transparent")
                                    border = None.none
                                    color = Color("#fca5a5")
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                    padding = Padding(2.px, 6.px)
                                }
                                onClick = {
                                    onUpdateCred(
                                        cred.copy(claimSets = cred.claimSets.filterIndexed { i, _ -> i != csIdx })
                                    )
                                }
                                +"Remove"
                            }
                        }
                    }

                    div {
                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                        cred.claims.forEachIndexed { cIdx, claim ->
                            val cid = effectiveOpenId4VpClaimId(claim, cIdx, isMdoc = isMdoc)
                            val included = cid in setIds
                            val isOnlyItem = included && setIds.size == 1
                            button {
                                key = "opt-$csIdx-$cIdx-$cid"
                                title = if (isOnlyItem) {
                                    "At least one claim is required per claim set"
                                } else {
                                    claim.path.joinToString(" / ")
                                }
                                css {
                                    padding = Padding(3.px, 8.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(if (included) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                                    background = Color(if (included) "#0c4a6e" else VerifierColors.SLATE_950)
                                    color = Color(if (included) "#e0f2fe" else VerifierColors.SLATE_300)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                    cursor = if (isOnlyItem) Cursor.default else Cursor.pointer
                                }
                                onClick = {
                                    if (included) {
                                        if (setIds.size > 1) {
                                            val updatedSet = setIds.filterNot { it == cid }
                                            val nextSets = cred.claimSets.toMutableList()
                                            nextSets[csIdx] = updatedSet
                                            onUpdateCred(cred.copy(claimSets = nextSets))
                                        }
                                    } else {
                                        val updatedSet = (claimIdsInOrder.filter { it == cid || it in setIds } +
                                            setIds.filter { it !in validClaimIdSet }).distinct()
                                        val nextSets = cred.claimSets.toMutableList()
                                        nextSets[csIdx] = updatedSet
                                        onUpdateCred(cred.copy(claimSets = nextSets))
                                    }
                                }
                                +if (included) "✓ $cid" else cid
                            }
                        }
                        setIds.filter { it !in validClaimIdSet }.forEach { unknownId ->
                            button {
                                key = "opt-$csIdx-unknown-$unknownId"
                                title = "Unknown claim id '$unknownId'; click to remove"
                                css {
                                    padding = Padding(3.px, 8.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                                    background = Color("#451a03")
                                    color = Color(VerifierColors.AMBER_400)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    val updatedSet = setIds.filterNot { it == unknownId }
                                    val nextSets = cred.claimSets.toMutableList()
                                    if (updatedSet.isEmpty()) {
                                        nextSets.removeAt(csIdx)
                                    } else {
                                        nextSets[csIdx] = updatedSet
                                    }
                                    onUpdateCred(cred.copy(claimSets = nextSets))
                                }
                                +"⚠ $unknownId ×"
                            }
                        }
                    }
                }
            }
            span {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +"Wallets evaluate claim_sets in order and return the first combination they can satisfy (DCQL Section 6.1)."
            }
        }
    }
}

private fun ChildrenBuilder.renderTrustedAuthoritiesSection(
    cred: OpenId4VpCredentialQueryDraft,
    expanded: Boolean,
    onToggleExpanded: () -> Unit,
    trustedAuthorityOptions: List<OpenId4VpTrustedAuthorityOption>,
    customAkiInput: String,
    onChangeCustomAkiInput: (String) -> Unit,
    customAkiError: String?,
    onChangeCustomAkiError: (String?) -> Unit,
    onUpdateCred: (OpenId4VpCredentialQueryDraft) -> Unit,
) {
    val akis = cred.trustedAuthorityAkis
    val optionByAki = trustedAuthorityOptions.associateBy { it.akiBase64Url }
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
                textAlign = web.cssom.TextAlign.start
                background = Color("transparent")
                border = None.none
                padding = 0.px
                cursor = Cursor.pointer
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 8.px
            }
            onClick = { onToggleExpanded() }
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                +"${if (expanded) "▼" else "▶"} Trusted Authorities (trusted_authorities)"
            }
            badgeChip(
                text = if (akis.isEmpty()) "Any" else "${akis.size} AKI",
                bgHex = if (akis.isEmpty()) VerifierColors.SLATE_800 else "#064e3b",
                fgHex = if (akis.isEmpty()) VerifierColors.SLATE_300 else VerifierColors.EMERALD_400,
            )
        }

        if (expanded) {
            if (akis.isEmpty()) {
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +"No AKI restrictions configured (any issuer matching trust evaluation is accepted by wallet)."
                }
            } else {
                div {
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                    akis.forEachIndexed { aIdx, aki ->
                        val matchedLabel = optionByAki[aki]?.label
                        div {
                            key = "aki-$aIdx-$aki"
                            css {
                                display = Display.flex
                                alignItems = AlignItems.center
                                gap = 6.px
                                background = Color("#0c4a6e")
                                color = Color("#e0f2fe")
                                padding = Padding(3.px, 8.px)
                                borderRadius = 6.px
                                fontSize = 11.px
                                fontFamily = FontFamily.monospace
                            }
                            +(if (matchedLabel != null) "$matchedLabel: $aki" else aki)
                            button {
                                title = "Remove trusted authority AKI"
                                css {
                                    background = Color("transparent")
                                    border = None.none
                                    color = Color("#93c5fd")
                                    cursor = Cursor.pointer
                                    padding = 0.px
                                }
                                onClick = {
                                    onUpdateCred(
                                        cred.copy(trustedAuthorityAkis = akis.filterIndexed { i, _ -> i != aIdx })
                                    )
                                }
                                +"×"
                            }
                        }
                    }
                }
            }

            if (trustedAuthorityOptions.isNotEmpty()) {
                val sortedOptions = trustedAuthorityOptions.sortedByDescending { opt ->
                    cred.docType.isNotBlank() && cred.docType in opt.docTypes
                }
                val remainingOptions = sortedOptions.filter { it.akiBase64Url !in akis }
                if (remainingOptions.isNotEmpty() && akis.size < MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS) {
                    select {
                        title = "Pick issuer AKI from Trusted Issuers"
                        value = ""
                        onChange = { ev ->
                            val chosen = ev.target.value
                            if (chosen.isNotEmpty() && chosen !in akis) {
                                onChangeCustomAkiError(null)
                                onUpdateCred(cred.copy(trustedAuthorityAkis = akis + chosen))
                            }
                        }
                        css {
                            width = 100.pct
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px
                            padding = Padding(4.px, 8.px)
                            color = Color(VerifierColors.SLATE_300)
                            fontSize = 11.px
                        }
                        option { value = ""; +"+ Pick from Trusted Issuers..." }
                        remainingOptions.forEach { opt ->
                            val matchHint = if (cred.docType.isNotBlank() && cred.docType in opt.docTypes) " [matches docType]" else ""
                            val previewAki = if (opt.akiBase64Url.length > 16) "${opt.akiBase64Url.take(16)}..." else opt.akiBase64Url
                            option {
                                value = opt.akiBase64Url
                                +"${opt.label}$matchHint ($previewAki)"
                            }
                        }
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                input {
                    type = "text".unsafeCast<InputType>()
                    title = "Base64url trusted authority AKI"
                    placeholder = "Base64url AKI (e.g. from issuer SKI)"
                    value = customAkiInput
                    onChange = { ev -> onChangeCustomAkiInput(ev.target.value) }
                    css {
                        flexGrow = web.cssom.number(1.0)
                        minWidth = 200.px
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 6.px
                        padding = Padding(4.px, 8.px)
                        color = Color(VerifierColors.SLATE_100)
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                    }
                }
                button {
                    css {
                        padding = Padding(4.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        try {
                            val normalizedAki = validateBase64UrlAki(customAkiInput)
                            if (normalizedAki in akis) {
                                onChangeCustomAkiError("AKI is already added to trusted_authorities.")
                            } else if (akis.size >= MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS) {
                                onChangeCustomAkiError("At most $MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS AKIs are supported.")
                            } else {
                                onChangeCustomAkiError(null)
                                onChangeCustomAkiInput("")
                                onUpdateCred(cred.copy(trustedAuthorityAkis = akis + normalizedAki))
                            }
                        } catch (e: Exception) {
                            onChangeCustomAkiError(e.message ?: "Invalid base64url AKI")
                        }
                    }
                    +"+ Add AKI"
                }
            }
            if (!customAkiError.isNullOrBlank()) {
                span {
                    css { fontSize = 10.px; color = Color("#fca5a5") }
                    +customAkiError
                }
            }
            span {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +"Restricts matching credentials to issuer CA chains containing at least one matching Authority Key Identifier (DCQL Section 6.1.1.1)."
            }
        }
    }
}

private fun ChildrenBuilder.renderSigningSection(
    draft: OpenId4VpRequestDraft,
    keyOptions: List<Pair<String, String>>,
    signerResolutions: Map<String, OpenId4VpClientIdResolution>,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
    onOpenReaderKeys: () -> Unit,
) {
    val uriRequiresSigned = draft.transportMode == OpenId4VpTransportMode.URI_SCHEME
    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 12.px
            padding = 14.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 10.px
        }
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            span {
                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                +"Request Signing & Verifier Identity (client_id)"
            }
            button {
                css {
                    padding = Padding(5.px, 10.px)
                    borderRadius = 6.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                    background = Color(VerifierColors.SLATE_800)
                    color = Color(VerifierColors.SKY_400)
                    fontSize = 11.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                }
                onClick = { onOpenReaderKeys() }
                +"Manage Reader Keys"
            }
        }

        if (uriRequiresSigned) {
            div {
                css { fontSize = 11.px; color = Color(VerifierColors.SKY_400) }
                +"URI Scheme transport uses compact signed Request Objects (JWS) with x509_san_dns: or x509_hash: client_id."
            }
        } else {
            div {
                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                OpenId4VpRequestAuthMode.entries.forEach { mode ->
                    val active = draft.authMode == mode
                    button {
                        key = mode.name
                        css {
                            padding = Padding(6.px, 12.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                            background = Color(if (active) "#0c4a6e" else VerifierColors.SLATE_950)
                            color = Color(if (active) "#e0f2fe" else VerifierColors.SLATE_300)
                            fontSize = 12.px
                            fontWeight = if (active) FontWeight.bold else FontWeight.normal
                            cursor = Cursor.pointer
                        }
                        onClick = { onChangeDraft(draft.copy(authMode = mode)) }
                        +mode.label
                    }
                }
            }
        }

        val needsSigners = uriRequiresSigned || draft.authMode != OpenId4VpRequestAuthMode.UNSIGNED
        if (needsSigners) {
            val activeSigners = if (draft.signers.isEmpty() && keyOptions.isNotEmpty()) {
                listOf(OpenId4VpSigningEntry(id = "default_signer", keyRef = keyOptions.first().first))
            } else {
                draft.signers
            }
            val displaySigners = if (!uriRequiresSigned && draft.authMode == OpenId4VpRequestAuthMode.SIGNED) {
                activeSigners.take(1)
            } else if (uriRequiresSigned) {
                activeSigners.take(1)
            } else {
                activeSigners
            }

            displaySigners.forEachIndexed { idx, signer ->
                val res = signerResolutions[signer.id]
                div {
                    key = signer.id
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
                        css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                        select {
                            value = signer.keyRef
                            onChange = { ev ->
                                val next = activeSigners.toMutableList()
                                next[idx] = signer.copy(keyRef = ev.target.value)
                                onChangeDraft(draft.copy(signers = next))
                            }
                            css {
                                flexGrow = web.cssom.number(1.0)
                                minWidth = 200.px
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 6.px
                                padding = Padding(5.px, 8.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 12.px
                            }
                            keyOptions.forEach { (kRef, kLabel) ->
                                option { value = kRef; +kLabel }
                            }
                        }
                        select {
                            value = signer.clientIdPrefix.name
                            onChange = { ev ->
                                val prefix = OpenId4VpClientIdPrefix.valueOf(ev.target.value)
                                val next = activeSigners.toMutableList()
                                next[idx] = signer.copy(clientIdPrefix = prefix)
                                onChangeDraft(draft.copy(signers = next))
                            }
                            css {
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 6.px
                                padding = Padding(5.px, 8.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 12.px
                            }
                            OpenId4VpClientIdPrefix.entries.forEach { p ->
                                option { value = p.name; +p.label }
                            }
                        }
                        if (!uriRequiresSigned && draft.authMode == OpenId4VpRequestAuthMode.MULTISIGNED && displaySigners.size > 1) {
                            button {
                                css {
                                    padding = Padding(4.px, 8.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                                    background = Color("#450a0a")
                                    color = Color("#fca5a5")
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    onChangeDraft(draft.copy(signers = activeSigners.filterIndexed { i, _ -> i != idx }))
                                }
                                +"Remove"
                            }
                        }
                    }

                    if (signer.clientIdPrefix == OpenId4VpClientIdPrefix.X509_SAN_DNS) {
                        input {
                            type = "text".unsafeCast<InputType>()
                            placeholder = "Optional DNS name override (defaults to cert dNSName SAN)"
                            value = signer.customDnsName
                            onChange = { ev ->
                                val next = activeSigners.toMutableList()
                                next[idx] = signer.copy(customDnsName = ev.target.value)
                                onChangeDraft(draft.copy(signers = next))
                            }
                            css {
                                width = 100.pct
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 6.px
                                padding = Padding(4.px, 8.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 11.px
                            }
                        }
                    }

                    if (res?.clientId != null) {
                        div {
                            css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.EMERALD_400); wordBreak = web.cssom.WordBreak.breakAll }
                            +"Resolved client_id: ${res.clientId}"
                        }
                    }
                    res?.error?.let { err ->
                        div { css { fontSize = 11.px; color = Color("#fca5a5") }; +"✗ $err" }
                    }
                    res?.warning?.let { warn ->
                        div { css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }; +"⚠ $warn" }
                    }
                }
            }

            if (!uriRequiresSigned && draft.authMode == OpenId4VpRequestAuthMode.MULTISIGNED && keyOptions.isNotEmpty()) {
                button {
                    css {
                        alignSelf = web.cssom.AlignSelf.flexStart
                        padding = Padding(5.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        val added = OpenId4VpSigningEntry(
                            id = newUiId("signer"),
                            keyRef = keyOptions.first().first,
                            clientIdPrefix = OpenId4VpClientIdPrefix.X509_HASH,
                        )
                        onChangeDraft(draft.copy(signers = activeSigners + added))
                    }
                    +"+ Add Co-Signer"
                }
            }
        }
    }
}

private fun credentialShortHint(
    cred: OpenId4VpCredentialQueryDraft,
    allDocTypes: List<DocumentType>,
): String = when (cred.format) {
    OpenId4VpCredentialFormat.MSO_MDOC, OpenId4VpCredentialFormat.MSO_MDOC_ZK -> {
        val docType = cred.docType.trim()
        allDocTypes.find { it.mdocDocumentType?.docType == docType }?.displayName
            ?: docType.substringAfterLast('.').takeIf { it.isNotBlank() }
            ?: cred.format.label
    }
    OpenId4VpCredentialFormat.DC_SD_JWT -> {
        allDocTypes.find { dt -> dt.jsonDocumentType?.vct in cred.vctValues }?.displayName
            ?: cred.vctValues.firstOrNull()?.substringAfterLast(':')?.substringAfterLast('/')
                ?.takeIf { it.isNotBlank() }
            ?: cred.format.label
    }
}

private fun credentialTooltip(
    cred: OpenId4VpCredentialQueryDraft,
    allDocTypes: List<DocumentType>,
): String = buildString {
    append("${cred.id.trim()} — ${cred.format.label}")
    when (cred.format) {
        OpenId4VpCredentialFormat.MSO_MDOC, OpenId4VpCredentialFormat.MSO_MDOC_ZK -> {
            val docType = cred.docType.trim()
            if (docType.isNotEmpty()) {
                val display = allDocTypes.find { it.mdocDocumentType?.docType == docType }?.displayName
                append(" (${if (display != null) "$display: $docType" else docType})")
            }
        }
        OpenId4VpCredentialFormat.DC_SD_JWT -> {
            val vcts = cred.vctValues.map { it.trim() }.filter { it.isNotEmpty() }
            if (vcts.isNotEmpty()) {
                append(" (${vcts.joinToString(", ")})")
            }
        }
    }
}

private fun ChildrenBuilder.renderOrderMoveButton(
    label: String,
    tooltip: String,
    isDisabled: Boolean,
    bgColor: String,
    onAction: () -> Unit,
) {
    button {
        disabled = isDisabled
        title = tooltip
        css {
            padding = Padding(2.px, 6.px)
            borderRadius = 4.px
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            background = Color(bgColor)
            color = Color(if (isDisabled) VerifierColors.SLATE_600 else VerifierColors.SLATE_300)
            fontSize = 11.px
            cursor = if (isDisabled) Cursor.notAllowed else Cursor.pointer
        }
        onClick = { if (!isDisabled) onAction() }
        +label
    }
}

private fun <T> List<T>.swapped(indexA: Int, indexB: Int): List<T> {
    val copy = toMutableList()
    val tmp = copy[indexA]
    copy[indexA] = copy[indexB]
    copy[indexB] = tmp
    return copy
}

private fun ChildrenBuilder.renderCredentialSetsSection(
    draft: OpenId4VpRequestDraft,
    allDocTypes: List<DocumentType>,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
) {
    val credEntries = draft.credentials
        .mapNotNull { cred ->
            val cid = cred.id.trim()
            if (cid.isEmpty()) null else cid to cred
        }
        .distinctBy { it.first }
    val credIdsInOrder = credEntries.map { it.first }
    val validCredIdSet = credIdsInOrder.toSet()

    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 12.px
            padding = 12.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 10.px
        }
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                +"Credential Sets (OR / AND Combinations)"
            }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px }
                if (draft.credentialSets.isNotEmpty()) {
                    button {
                        css {
                            padding = Padding(4.px, 8.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                            background = Color("#450a0a")
                            color = Color("#fca5a5")
                            fontSize = 11.px
                            cursor = Cursor.pointer
                        }
                        onClick = { onChangeDraft(draft.copy(credentialSets = emptyList())) }
                        +"Clear"
                    }
                }
                button {
                    disabled = credIdsInOrder.isEmpty()
                    css {
                        padding = Padding(4.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(if (credIdsInOrder.isEmpty()) VerifierColors.SLATE_600 else VerifierColors.VIOLET_400)
                        fontSize = 11.px
                        cursor = if (credIdsInOrder.isEmpty()) Cursor.notAllowed else Cursor.pointer
                    }
                    onClick = {
                        if (credIdsInOrder.isNotEmpty()) {
                            val options = if (draft.credentialSets.isEmpty()) {
                                credIdsInOrder.map { listOf(it) }
                            } else {
                                val singleOptionIds = draft.credentialSets
                                    .flatMap { it.options }
                                    .filter { it.size == 1 }
                                    .map { it.first() }
                                    .toSet()
                                val candidate = credIdsInOrder.firstOrNull { it !in singleOptionIds }
                                    ?: credIdsInOrder.first()
                                listOf(listOf(candidate))
                            }
                            val newSet = OpenId4VpCredentialSetDraft(
                                id = newUiId("cset"),
                                options = options,
                                required = true,
                            )
                            onChangeDraft(draft.copy(credentialSets = draft.credentialSets + newSet))
                        }
                    }
                    +"+ Add Credential Set"
                }
            }
        }
        if (draft.credentialSets.isEmpty()) {
            if (credIdsInOrder.isEmpty()) {
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +"Add at least one credential above before configuring credential_sets."
                }
            } else {
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +"None configured (all listed credentials are required together). Add credential sets to specify OR alternatives, compound AND combinations, or optional credentials."
                }
                if (credIdsInOrder.size >= 2) {
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                        span {
                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                            +"Quick start:"
                        }
                        button {
                            css {
                                padding = Padding(4.px, 9.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color("#5b21b6"))
                                background = Color("#2e1065")
                                color = Color(VerifierColors.VIOLET_400)
                                fontSize = 11.px
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val newSet = OpenId4VpCredentialSetDraft(
                                    id = newUiId("cset"),
                                    options = credIdsInOrder.map { listOf(it) },
                                    required = true,
                                )
                                onChangeDraft(draft.copy(credentialSets = listOf(newSet)))
                            }
                            +"Any One (OR)"
                        }
                        button {
                            css {
                                padding = Padding(4.px, 9.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SLATE_300)
                                fontSize = 11.px
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val primarySet = OpenId4VpCredentialSetDraft(
                                    id = newUiId("cset"),
                                    options = listOf(listOf(credIdsInOrder.first())),
                                    required = true,
                                )
                                val optionalSet = OpenId4VpCredentialSetDraft(
                                    id = newUiId("cset"),
                                    options = credIdsInOrder.drop(1).map { listOf(it) },
                                    required = false,
                                )
                                onChangeDraft(draft.copy(credentialSets = listOf(primarySet, optionalSet)))
                            }
                            +"Required + Optional"
                        }
                    }
                }
            }
        } else {
            draft.credentialSets.forEachIndexed { sIdx, cset ->
                renderCredentialSetCard(
                    draft = draft,
                    sIdx = sIdx,
                    cset = cset,
                    credEntries = credEntries,
                    credIdsInOrder = credIdsInOrder,
                    validCredIdSet = validCredIdSet,
                    allDocTypes = allDocTypes,
                    onChangeDraft = onChangeDraft,
                )
            }
            span {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +"Each credential set is evaluated independently (Required sets must be satisfied; Optional sets may be omitted). Within a set, the wallet satisfies one OR option by presenting all credentials selected in that option (DCQL Section 6.2)."
            }
        }
    }
}

private fun ChildrenBuilder.renderCredentialSetCard(
    draft: OpenId4VpRequestDraft,
    sIdx: Int,
    cset: OpenId4VpCredentialSetDraft,
    credEntries: List<Pair<String, OpenId4VpCredentialQueryDraft>>,
    credIdsInOrder: List<String>,
    validCredIdSet: Set<String>,
    allDocTypes: List<DocumentType>,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
) {
    fun updateSet(updated: OpenId4VpCredentialSetDraft) {
        val next = draft.credentialSets.toMutableList()
        next[sIdx] = updated
        onChangeDraft(draft.copy(credentialSets = next))
    }

    div {
        key = cset.id
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 10.px
            padding = 10.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 8.px
        }
        // Set Header Row
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"Set #${sIdx + 1}"
                }
                // Required / Optional segmented toggle
                div {
                    css {
                        display = Display.flex
                        gap = 2.px
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 6.px
                        padding = 2.px
                    }
                    button {
                        css {
                            padding = Padding(2.px, 8.px)
                            borderRadius = 4.px
                            border = None.none
                            background = Color(if (cset.required) "#064e3b" else "transparent")
                            color = Color(if (cset.required) VerifierColors.EMERALD_400 else VerifierColors.SLATE_400)
                            fontSize = 11.px
                            if (cset.required) fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { if (!cset.required) updateSet(cset.copy(required = true)) }
                        +"Required"
                    }
                    button {
                        css {
                            padding = Padding(2.px, 8.px)
                            borderRadius = 4.px
                            border = None.none
                            background = Color(if (!cset.required) "#78350f" else "transparent")
                            color = Color(if (!cset.required) VerifierColors.AMBER_400 else VerifierColors.SLATE_400)
                            fontSize = 11.px
                            if (!cset.required) fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { if (cset.required) updateSet(cset.copy(required = false)) }
                        +"Optional"
                    }
                }
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +"(${cset.options.size} option${if (cset.options.size == 1) "" else "s"})"
                }
            }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px }
                if (draft.credentialSets.size > 1) {
                    renderOrderMoveButton(
                        label = "↑",
                        tooltip = "Move set up",
                        isDisabled = sIdx == 0,
                        bgColor = VerifierColors.SLATE_900,
                    ) {
                        onChangeDraft(draft.copy(credentialSets = draft.credentialSets.swapped(sIdx, sIdx - 1)))
                    }
                    renderOrderMoveButton(
                        label = "↓",
                        tooltip = "Move set down",
                        isDisabled = sIdx == draft.credentialSets.lastIndex,
                        bgColor = VerifierColors.SLATE_900,
                    ) {
                        onChangeDraft(draft.copy(credentialSets = draft.credentialSets.swapped(sIdx, sIdx + 1)))
                    }
                }
                button {
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color("#fca5a5")
                        fontSize = 11.px
                        cursor = Cursor.pointer
                        padding = Padding(2.px, 6.px)
                    }
                    onClick = {
                        onChangeDraft(draft.copy(credentialSets = draft.credentialSets.filterIndexed { i, _ -> i != sIdx }))
                    }
                    +"Remove Set"
                }
            }
        }

        // OR Options within the Set
        cset.options.forEachIndexed { oIdx, optionCredIds ->
            if (oIdx > 0) {
                div {
                    key = "${cset.id}-or-$oIdx"
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; margin = Margin(2.px, 0.px) }
                    div { css { flexGrow = web.cssom.number(1.0); height = 1.px; background = Color(VerifierColors.SLATE_800) } }
                    span {
                        css {
                            fontSize = 10.px
                            fontWeight = FontWeight.bold
                            color = Color(VerifierColors.VIOLET_400)
                            background = Color("#2e1065")
                            border = Border(1.px, LineStyle.solid, Color("#5b21b6"))
                            borderRadius = 999.px
                            padding = Padding(1.px, 8.px)
                        }
                        +"OR"
                    }
                    div { css { flexGrow = web.cssom.number(1.0); height = 1.px; background = Color(VerifierColors.SLATE_800) } }
                }
            }
            div {
                key = "${cset.id}-opt-$oIdx"
                css {
                    background = Color(VerifierColors.SLATE_900)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 8.px
                    padding = 8.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                        span {
                            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                            +"Option #${oIdx + 1}"
                        }
                        span {
                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                            +"(${optionCredIds.size} credential${if (optionCredIds.size == 1) "" else "s"}${if (optionCredIds.size > 1) " — all required together" else ""})"
                        }
                    }
                    if (cset.options.size > 1) {
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px }
                            renderOrderMoveButton(
                                label = "↑",
                                tooltip = "Move option up",
                                isDisabled = oIdx == 0,
                                bgColor = VerifierColors.SLATE_950,
                            ) {
                                updateSet(cset.copy(options = cset.options.swapped(oIdx, oIdx - 1)))
                            }
                            renderOrderMoveButton(
                                label = "↓",
                                tooltip = "Move option down",
                                isDisabled = oIdx == cset.options.lastIndex,
                                bgColor = VerifierColors.SLATE_950,
                            ) {
                                updateSet(cset.copy(options = cset.options.swapped(oIdx, oIdx + 1)))
                            }
                            button {
                                title = "Remove option"
                                css {
                                    background = Color("transparent")
                                    border = None.none
                                    color = Color("#fca5a5")
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                    padding = Padding(2.px, 6.px)
                                }
                                onClick = {
                                    updateSet(cset.copy(options = cset.options.filterIndexed { i, _ -> i != oIdx }))
                                }
                                +"Remove"
                            }
                        }
                    }
                }

                div {
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                    credEntries.forEachIndexed { cIdx, (cid, cred) ->
                        val included = cid in optionCredIds
                        val isOnlyItem = included && optionCredIds.size == 1
                        val shortHint = credentialShortHint(cred, allDocTypes)
                        button {
                            key = "${cset.id}-opt-$oIdx-cred-$cIdx-$cid"
                            title = if (isOnlyItem) {
                                "At least one credential is required per option (use Remove to delete the option)"
                            } else {
                                credentialTooltip(cred, allDocTypes)
                            }
                            css {
                                padding = Padding(3.px, 8.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(if (included) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                                background = Color(if (included) "#0c4a6e" else VerifierColors.SLATE_950)
                                color = Color(if (included) "#e0f2fe" else VerifierColors.SLATE_300)
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                                cursor = if (isOnlyItem) Cursor.default else Cursor.pointer
                            }
                            onClick = {
                                if (included) {
                                    if (optionCredIds.size > 1) {
                                        val updatedOpt = optionCredIds.filterNot { it == cid }
                                        val nextOpts = cset.options.toMutableList()
                                        nextOpts[oIdx] = updatedOpt
                                        updateSet(cset.copy(options = nextOpts))
                                    }
                                } else {
                                    val updatedOpt = (credIdsInOrder.filter { it == cid || it in optionCredIds } +
                                        optionCredIds.filter { it !in validCredIdSet }).distinct()
                                    val nextOpts = cset.options.toMutableList()
                                    nextOpts[oIdx] = updatedOpt
                                    updateSet(cset.copy(options = nextOpts))
                                }
                            }
                            +if (included) "✓ $cid" else cid
                            if (shortHint.isNotBlank() && !shortHint.equals(cid, ignoreCase = true)) {
                                span {
                                    css {
                                        fontFamily = FontFamily.sansSerif
                                        fontSize = 10.px
                                        color = Color(if (included) "#bae6fd" else VerifierColors.SLATE_400)
                                    }
                                    +" · $shortHint"
                                }
                            }
                        }
                    }
                    optionCredIds.filter { it !in validCredIdSet }.forEach { unknownId ->
                        button {
                            key = "${cset.id}-opt-$oIdx-unknown-$unknownId"
                            title = "Unknown credential id '$unknownId'; click to remove"
                            css {
                                padding = Padding(3.px, 8.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                                background = Color("#451a03")
                                color = Color(VerifierColors.AMBER_400)
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val updatedOpt = optionCredIds.filterNot { it == unknownId }
                                val nextOpts = if (updatedOpt.isEmpty()) {
                                    cset.options.filterIndexed { i, _ -> i != oIdx }
                                } else {
                                    cset.options.toMutableList().apply { this[oIdx] = updatedOpt }
                                }
                                if (nextOpts.isEmpty()) {
                                    onChangeDraft(draft.copy(credentialSets = draft.credentialSets.filterIndexed { i, _ -> i != sIdx }))
                                } else {
                                    updateSet(cset.copy(options = nextOpts))
                                }
                            }
                            +"⚠ $unknownId ×"
                        }
                    }
                }
            }
        }

        // Set Footer Row
        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            button {
                disabled = credIdsInOrder.isEmpty()
                css {
                    padding = Padding(3.px, 9.px)
                    borderRadius = 6.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    background = Color(VerifierColors.SLATE_900)
                    color = Color(if (credIdsInOrder.isEmpty()) VerifierColors.SLATE_600 else VerifierColors.VIOLET_400)
                    fontSize = 11.px
                    cursor = if (credIdsInOrder.isEmpty()) Cursor.notAllowed else Cursor.pointer
                }
                onClick = {
                    if (credIdsInOrder.isNotEmpty()) {
                        val singleOptIds = cset.options.filter { it.size == 1 }.map { it.first() }.toSet()
                        val nextCredId = credIdsInOrder.firstOrNull { it !in singleOptIds } ?: credIdsInOrder.first()
                        updateSet(cset.copy(options = cset.options + listOf(listOf(nextCredId))))
                    }
                }
                +"+ Add OR Option"
            }
            span {
                css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                +formatCredentialSetSummary(cset)
            }
        }
    }
}

private fun ChildrenBuilder.renderTransactionDataSection(
    draft: OpenId4VpRequestDraft,
    txKind: String,
    onChangeTxKind: (String) -> Unit,
    payPayee: String,
    onChangePayPayee: (String) -> Unit,
    payCurrency: String,
    onChangePayCurrency: (String) -> Unit,
    payAmount: String,
    onChangePayAmount: (String) -> Unit,
    pingText: String,
    onChangePingText: (String) -> Unit,
    pingBlobHex: String,
    onChangePingBlobHex: (String) -> Unit,
    customTxJson: String,
    onChangeCustomTxJson: (String) -> Unit,
    txError: String,
    onChangeTxError: (String) -> Unit,
    onChangeDraft: (OpenId4VpRequestDraft) -> Unit,
) {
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
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.EMERALD_400) }
                +"Transaction Data (OpenID4VP Section 5.1 / Tx Confirmation)"
            }
            select {
                value = txKind
                onChange = { onChangeTxKind(it.target.value); onChangeTxError("") }
                css {
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 6.px
                    padding = Padding(4.px, 8.px)
                    color = Color(VerifierColors.SLATE_100)
                    fontSize = 11.px
                }
                option { value = "payment"; +"Payment Transaction" }
                option { value = "ping"; +"Ping Transaction" }
                option { value = "custom"; +"Custom JSON" }
            }
        }

        div {
            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
            when (txKind) {
                "payment" -> {
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Payee name"
                        value = payPayee
                        onChange = { onChangePayPayee(it.target.value) }
                        css {
                            width = 160.px; background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px; padding = Padding(4.px, 8.px)
                            color = Color(VerifierColors.SLATE_100); fontSize = 11.px
                        }
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Currency"
                        value = payCurrency
                        onChange = { onChangePayCurrency(it.target.value) }
                        css {
                            width = 70.px; background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px; padding = Padding(4.px, 8.px)
                            color = Color(VerifierColors.SLATE_100); fontSize = 11.px
                        }
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Amount"
                        value = payAmount
                        onChange = { onChangePayAmount(it.target.value) }
                        css {
                            width = 90.px; background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px; padding = Padding(4.px, 8.px)
                            color = Color(VerifierColors.SLATE_100); fontSize = 11.px
                        }
                    }
                }
                "ping" -> {
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Ping string"
                        value = pingText
                        onChange = { onChangePingText(it.target.value) }
                        css {
                            width = 190.px; background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px; padding = Padding(4.px, 8.px)
                            color = Color(VerifierColors.SLATE_100); fontSize = 11.px
                        }
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        placeholder = "Hex blob"
                        value = pingBlobHex
                        onChange = { onChangePingBlobHex(it.target.value) }
                        css {
                            width = 130.px; background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px; padding = Padding(4.px, 8.px)
                            color = Color(VerifierColors.SLATE_100); fontSize = 11.px
                        }
                    }
                }
                else -> {
                    textarea {
                        value = customTxJson
                        onChange = { onChangeCustomTxJson(it.target.value) }
                        css {
                            width = 100.pct; minHeight = 56.px; background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 6.px; padding = 6.px; fontFamily = FontFamily.monospace
                            color = Color(VerifierColors.SLATE_100); fontSize = 11.px
                        }
                    }
                }
            }
            button {
                disabled = draft.credentials.isEmpty()
                css {
                    padding = Padding(5.px, 10.px)
                    borderRadius = 6.px
                    border = None.none
                    background = Color(if (draft.credentials.isEmpty()) VerifierColors.SLATE_700 else VerifierColors.EMERALD_600)
                    color = Color(if (draft.credentials.isEmpty()) VerifierColors.SLATE_400 else "#ffffff")
                    fontSize = 11.px
                    fontWeight = FontWeight.bold
                    cursor = if (draft.credentials.isEmpty()) Cursor.notAllowed else Cursor.pointer
                }
                onClick = {
                    try {
                        val targetIds = draft.credentials.map { it.id }
                        require(targetIds.isNotEmpty()) { "Add at least one credential before adding transaction_data" }
                        val newTx = when (txKind) {
                            "payment" -> {
                                val amt = payAmount.trim().toDoubleOrNull()
                                    ?: throw IllegalArgumentException("Invalid payment amount '$payAmount'")
                                buildPaymentTransactionDataDraft(payPayee, payCurrency, amt, targetIds)
                            }
                            "ping" -> buildPingTransactionDataDraft(pingText, pingBlobHex, targetIds)
                            else -> {
                                val elem = Json.parseToJsonElement(customTxJson) as? JsonObject
                                    ?: throw IllegalArgumentException("Transaction JSON must be an object")
                                OpenId4VpTransactionDataDraft(
                                    id = newUiId("tx_custom"),
                                    type = elem["type"]?.toString()?.trim('"') ?: "custom",
                                    credentialIds = targetIds,
                                    jsonPayload = customTxJson,
                                )
                            }
                        }
                        onChangeTxError("")
                        onChangeDraft(draft.copy(transactionData = draft.transactionData + newTx))
                    } catch (e: Exception) {
                        onChangeTxError(e.message ?: e.toString())
                    }
                }
                +"+ Add Transaction Data"
            }
        }
        if (txError.isNotEmpty()) {
            div { css { fontSize = 11.px; color = Color("#fca5a5") }; +txError }
        }
        draft.transactionData.forEachIndexed { tIdx, tx ->
            div {
                key = tx.id
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 8.px
                    background = Color(VerifierColors.SLATE_950)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                    borderRadius = 6.px
                    padding = Padding(6.px, 8.px)
                    fontSize = 11.px
                }
                div {
                    css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                    badgeChip(tx.type, "#064e3b", VerifierColors.EMERALD_400)
                    span {
                        css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); wordBreak = web.cssom.WordBreak.breakAll }
                        +tx.jsonPayload
                    }
                }
                button {
                    css { background = Color("transparent"); border = None.none; color = Color("#fca5a5"); cursor = Cursor.pointer }
                    onClick = {
                        onChangeDraft(draft.copy(transactionData = draft.transactionData.filterIndexed { i, _ -> i != tIdx }))
                    }
                    +"×"
                }
            }
        }
    }
}
