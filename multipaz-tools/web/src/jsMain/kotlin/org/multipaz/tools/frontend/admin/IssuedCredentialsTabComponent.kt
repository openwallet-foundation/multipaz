@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.admin

import emotion.react.css
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.span
import react.useEffect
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
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.TextDecoration
import web.cssom.WordBreak
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.HTMLInputElement
import web.html.InputType
import kotlin.time.Instant

external interface IssuedCredentialsTabProps : Props {
    var typeSummaries: List<AdminIssuedCredentialTypeSummaryDto>
    var typesLoading: Boolean
    var selectedTypeId: String?
    var onSelectType: ((String?) -> Unit)?
    var onRefreshTypes: () -> Unit
    var onUnauthorized: () -> Unit
    var onToast: (String) -> Unit
}

private fun formatIssuedUtcDateTime(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')} " +
        "${dt.hour.toString().padStart(2, '0')}:${dt.minute.toString().padStart(2, '0')} UTC"
}

private fun formatFlowLabel(flowType: String): String = when (flowType) {
    "authorization_code" -> "Auth Code"
    "pre_authorized" -> "Pre-authorized"
    "mpzpass" -> "MpzPass"
    else -> flowType
}

private fun isSafeStatusListHref(uri: String): Boolean {
    val lower = uri.trim().lowercase()
    return lower.startsWith("https://") || lower.startsWith("http://") || lower.startsWith("/")
}

/**
 * Two-level Server Admin tab for inspecting issued credentials by credential type and wallet
 * instance, tracking per-credential wallet IP addresses, and performing permanent one-way
 * revocation of individual credentials or all credentials for a wallet instance.
 */
val IssuedCredentialsTabComponent: FC<IssuedCredentialsTabProps> = FC { props ->
    var localSelectedTypeId by useState<String?>(null)
    val currentTypeId = if (props.onSelectType != null) props.selectedTypeId else localSelectedTypeId
    var typeSearchQuery by useState("")
    var instances by useState<List<AdminWalletInstanceDto>>(emptyList())
    var instancesLoading by useState(false)
    var searchQuery by useState("")
    var expandedInstanceIds by useState<Set<String>>(emptySet())
    var detailsByInstanceId by useState<Map<String, AdminWalletInstanceDetailDto>>(emptyMap())
    var loadingInstanceIds by useState<Set<String>>(emptySet())
    var confirmRevokeAllInstanceId by useState<String?>(null)
    var busyRevokeAllInstanceId by useState<String?>(null)
    var confirmDeleteInstanceId by useState<String?>(null)
    var busyDeleteInstanceId by useState<String?>(null)
    var confirmRevokeCredId by useState<String?>(null)
    var busyRevokeCredId by useState<String?>(null)
    var tabError by useState<String?>(null)
    val instancesRequestSeqRef = useRef(0)

    fun loadInstances(configId: String) {
        val seq = (instancesRequestSeqRef.current ?: 0) + 1
        instancesRequestSeqRef.current = seq
        instancesLoading = true
        tabError = null
        mainScope.launch {
            try {
                val loaded = AdminApiClient.listWalletInstancesForType(configId)
                if (instancesRequestSeqRef.current == seq) {
                    instances = loaded
                }
            } catch (e: AdminApiException) {
                if (instancesRequestSeqRef.current == seq) {
                    if (e.status == 401) {
                        props.onUnauthorized()
                    } else {
                        tabError = e.message ?: "Failed to load wallet instances."
                    }
                }
            } catch (e: Throwable) {
                if (instancesRequestSeqRef.current == seq) {
                    tabError = e.message ?: "Failed to load wallet instances."
                }
            } finally {
                if (instancesRequestSeqRef.current == seq) {
                    instancesLoading = false
                }
            }
        }
    }

    useEffect(currentTypeId) {
        instancesRequestSeqRef.current = (instancesRequestSeqRef.current ?: 0) + 1
        searchQuery = ""
        expandedInstanceIds = emptySet()
        detailsByInstanceId = emptyMap()
        confirmRevokeAllInstanceId = null
        confirmDeleteInstanceId = null
        confirmRevokeCredId = null
        tabError = null
        instances = emptyList()
        val typeId = currentTypeId
        if (typeId != null) {
            loadInstances(typeId)
        } else {
            instancesLoading = false
        }
    }

    fun loadInstanceDetail(instanceId: String) {
        loadingInstanceIds = loadingInstanceIds + instanceId
        tabError = null
        mainScope.launch {
            try {
                val detail = AdminApiClient.getWalletInstanceDetail(instanceId)
                detailsByInstanceId = detailsByInstanceId + (instanceId to detail)
                instances = instances.map { if (it.instanceId == instanceId) detail.instance else it }
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    props.onUnauthorized()
                } else {
                    tabError = e.message ?: "Failed to load wallet instance details."
                }
            } catch (e: Throwable) {
                tabError = e.message ?: "Failed to load wallet instance details."
            } finally {
                loadingInstanceIds = loadingInstanceIds - instanceId
            }
        }
    }

    fun selectType(configId: String?) {
        val cb = props.onSelectType
        if (cb != null) {
            cb(configId)
        } else {
            localSelectedTypeId = configId
        }
    }

    fun revokeSingleCredential(instanceId: String, credId: String) {
        busyRevokeCredId = credId
        tabError = null
        mainScope.launch {
            try {
                val updatedCred = AdminApiClient.revokeIssuedCredential(credId)
                confirmRevokeCredId = null
                val existingDetail = detailsByInstanceId[instanceId]
                if (existingDetail != null) {
                    val updatedCreds = existingDetail.credentials.map {
                        if (it.id == credId) updatedCred else it
                    }
                    val activeCount = updatedCreds.count { it.status == "valid" }
                    val revokedCount = updatedCreds.count { it.status == "revoked" }
                    val expiredCount = updatedCreds.count { it.status == "expired" }
                    val updatedInst = existingDetail.instance.copy(
                        activeCredentials = activeCount,
                        revokedCredentials = revokedCount,
                        expiredCredentials = expiredCount,
                    )
                    detailsByInstanceId = detailsByInstanceId + (
                        instanceId to AdminWalletInstanceDetailDto(
                            instance = updatedInst,
                            credentials = updatedCreds,
                        )
                    )
                    instances = instances.map { if (it.instanceId == instanceId) updatedInst else it }
                } else {
                    loadInstanceDetail(instanceId)
                }
                props.onRefreshTypes()
                props.onToast("Revoked credential ${credId.take(8)}")
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    props.onUnauthorized()
                } else {
                    tabError = e.message ?: "Failed to revoke credential."
                }
            } catch (e: Throwable) {
                tabError = e.message ?: "Failed to revoke credential."
            } finally {
                busyRevokeCredId = null
            }
        }
    }

    fun revokeAllForInstance(instanceId: String) {
        busyRevokeAllInstanceId = instanceId
        tabError = null
        mainScope.launch {
            try {
                val updatedDetail = AdminApiClient.revokeAllInstanceCredentials(instanceId)
                confirmRevokeAllInstanceId = null
                confirmRevokeCredId = null
                detailsByInstanceId = detailsByInstanceId + (instanceId to updatedDetail)
                instances = instances.map { if (it.instanceId == instanceId) updatedDetail.instance else it }
                props.onRefreshTypes()
                props.onToast("Revoked all credentials for ${updatedDetail.instance.walletName}")
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    props.onUnauthorized()
                } else {
                    tabError = e.message ?: "Failed to revoke all credentials for instance."
                }
            } catch (e: Throwable) {
                tabError = e.message ?: "Failed to revoke all credentials for instance."
            } finally {
                busyRevokeAllInstanceId = null
            }
        }
    }

    fun revokeAndDeleteInstance(inst: AdminWalletInstanceDto) {
        busyDeleteInstanceId = inst.instanceId
        tabError = null
        mainScope.launch {
            try {
                AdminApiClient.revokeAndDeleteWalletInstance(inst.instanceId)
                confirmDeleteInstanceId = null
                confirmRevokeAllInstanceId = null
                confirmRevokeCredId = null
                instances = instances.filterNot { it.instanceId == inst.instanceId }
                expandedInstanceIds = expandedInstanceIds - inst.instanceId
                detailsByInstanceId = detailsByInstanceId - inst.instanceId
                props.onRefreshTypes()
                props.onToast("Revoked and deleted ${inst.walletName} instance")
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    props.onUnauthorized()
                } else {
                    tabError = e.message ?: "Failed to revoke and delete wallet instance."
                }
            } catch (e: Throwable) {
                tabError = e.message ?: "Failed to revoke and delete wallet instance."
            } finally {
                busyDeleteInstanceId = null
            }
        }
    }

    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 16.px }

        if (tabError != null) {
            div {
                css {
                    background = Color("rgba(220, 38, 38, 0.14)")
                    border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                    borderRadius = 8.px
                    padding = Padding(10.px, 14.px)
                    fontSize = 13.px
                    color = Color("#fca5a5")
                }
                +tabError!!
            }
        }

        if (currentTypeId == null) {
            // ==================== LEVEL 1: CREDENTIAL TYPES ====================
            val filteredTypes = if (typeSearchQuery.isBlank()) {
                props.typeSummaries
            } else {
                val q = typeSearchQuery.trim().lowercase()
                props.typeSummaries.filter {
                    it.name.lowercase().contains(q) ||
                        it.configurationId.lowercase().contains(q) ||
                        it.docTypeOrVct.lowercase().contains(q) ||
                        it.format.lowercase().contains(q)
                }
            }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 12.px
                }
                input {
                    type = "search".unsafeCast<InputType>()
                    value = typeSearchQuery
                    placeholder = "Filter credential types…"
                    css {
                        flexGrow = number(1.0)
                        maxWidth = 360.px
                        background = Color("#0f172a")
                        color = Color("#f1f5f9")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 8.px
                        padding = Padding(9.px, 12.px)
                        fontSize = 13.px
                    }
                    onChange = { typeSearchQuery = it.target.unsafeCast<HTMLInputElement>().value }
                }
                button {
                    css {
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
                    onClick = { props.onRefreshTypes() }
                    +"Refresh"
                }
            }

            if (props.typesLoading && props.typeSummaries.isEmpty()) {
                div {
                    css { color = Color("#94a3b8"); fontSize = 13.px; padding = 16.px }
                    +"Loading issued credential types…"
                }
            } else if (filteredTypes.isEmpty()) {
                div {
                    css {
                        background = Color("#1e293b")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 12.px
                        padding = 32.px
                        textAlign = TextAlign.center
                        color = Color("#94a3b8")
                        fontSize = 14.px
                    }
                    +"No credential types match \"$typeSearchQuery\"."
                }
            } else {
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                    filteredTypes.forEach { summary ->
                        button {
                            key = summary.configurationId
                            css {
                                width = 100.pct
                                textAlign = TextAlign.left
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 14.px
                                display = Display.flex
                                justifyContent = JustifyContent.spaceBetween
                                alignItems = AlignItems.center
                                flexWrap = FlexWrap.wrap
                                gap = 12.px
                                cursor = Cursor.pointer
                                hover { borderColor = Color("#3b82f6") }
                            }
                            onClick = { selectType(summary.configurationId) }

                            div {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 12.px; minWidth = 0.px }
                                img {
                                    src = summary.logoUrl
                                    alt = summary.name
                                    css {
                                        width = 64.px
                                        height = 40.px
                                        objectFit = ObjectFit.cover
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                                    }
                                }
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                                    div {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                        span {
                                            css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                                            +summary.name
                                        }
                                        renderPill(
                                            text = summary.format,
                                            bg = "#0f172a",
                                            fg = "#93c5fd",
                                            borderColor = "#334155",
                                        )
                                        code {
                                            css {
                                                fontFamily = FontFamily.monospace
                                                fontSize = 11.px
                                                color = Color("#94a3b8")
                                            }
                                            +summary.configurationId
                                        }
                                    }
                                    span {
                                        css { fontSize = 12.px; color = Color("#94a3b8") }
                                        +(summary.lastIssuedAtEpochSeconds?.let {
                                            "Last issued ${formatIssuedUtcDateTime(it)}"
                                        } ?: "None issued yet")
                                    }
                                }
                            }

                            div {
                                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                renderPill(
                                    text = "${summary.instanceCount} wallet instance${if (summary.instanceCount == 1) "" else "s"}",
                                    bg = "#0f172a",
                                    fg = "#e2e8f0",
                                    borderColor = "#475569",
                                )
                                renderPill(
                                    text = "${summary.activeCredentials} active",
                                    bg = if (summary.activeCredentials > 0) "#064e3b" else "#0f172a",
                                    fg = if (summary.activeCredentials > 0) "#34d399" else "#94a3b8",
                                    borderColor = if (summary.activeCredentials > 0) "#059669" else "#334155",
                                )
                                if (summary.revokedCredentials > 0) {
                                    renderPill(
                                        text = "${summary.revokedCredentials} revoked",
                                        bg = "#450a0a",
                                        fg = "#fca5a5",
                                        borderColor = "#dc2626",
                                    )
                                }
                                if (summary.expiredCredentials > 0) {
                                    renderPill(
                                        text = "${summary.expiredCredentials} expired",
                                        bg = "#451a03",
                                        fg = "#fcd34d",
                                        borderColor = "#b45309",
                                    )
                                }
                                span { css { color = Color("#60a5fa"); fontSize = 13.px; fontWeight = FontWeight.bold }; +"→" }
                            }
                        }
                    }
                }
            }
        } else {
            // ==================== LEVEL 2: WALLET INSTANCES FOR TYPE ====================
            val selectedSummary = props.typeSummaries.firstOrNull { it.configurationId == currentTypeId }
            val filteredInstances = if (searchQuery.isBlank()) {
                instances
            } else {
                val q = searchQuery.trim().lowercase()
                instances.filter { inst ->
                    inst.walletName.lowercase().contains(q) ||
                        inst.clientId.lowercase().contains(q) ||
                        inst.holderName.lowercase().contains(q) ||
                        inst.cardTitle.lowercase().contains(q) ||
                        inst.lastClientIp.lowercase().contains(q) ||
                        inst.clientIps.any { it.lowercase().contains(q) }
                }
            }

            // Breadcrumb & Header
            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 12.px
                }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 12.px; flexWrap = FlexWrap.wrap }
                    button {
                        css {
                            background = Color("#0f172a")
                            color = Color("#93c5fd")
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                            borderRadius = 8.px
                            padding = Padding(7.px, 12.px)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            hover { borderColor = Color("#3b82f6") }
                        }
                        onClick = { selectType(null) }
                        +"← All Credential Types"
                    }
                    if (selectedSummary != null) {
                        img {
                            src = selectedSummary.logoUrl
                            alt = selectedSummary.name
                            css {
                                width = 48.px
                                height = 30.px
                                objectFit = ObjectFit.cover
                                borderRadius = 5.px
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                            }
                        }
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                            h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +selectedSummary.name }
                            code {
                                css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#94a3b8") }
                                +"${selectedSummary.configurationId} · ${selectedSummary.format}"
                            }
                        }
                    } else {
                        h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +currentTypeId }
                    }
                }
                button {
                    css {
                        background = Color("#0f172a")
                        color = Color("#e2e8f0")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 14.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                        hover { borderColor = Color("#3b82f6") }
                    }
                    onClick = {
                        loadInstances(currentTypeId)
                        expandedInstanceIds.forEach { loadInstanceDetail(it) }
                        props.onRefreshTypes()
                    }
                    +"Refresh"
                }
            }

            // Search bar
            input {
                type = "search".unsafeCast<InputType>()
                value = searchQuery
                placeholder = "Filter by wallet name, client ID, holder, or IP address…"
                css {
                    maxWidth = 440.px
                    background = Color("#0f172a")
                    color = Color("#f1f5f9")
                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                    borderRadius = 8.px
                    padding = Padding(9.px, 12.px)
                    fontSize = 13.px
                }
                onChange = { searchQuery = it.target.unsafeCast<HTMLInputElement>().value }
            }

            if (instancesLoading) {
                div {
                    css { color = Color("#94a3b8"); fontSize = 13.px; padding = 16.px }
                    +"Loading wallet instances…"
                }
            } else if (filteredInstances.isEmpty()) {
                div {
                    css {
                        background = Color("#1e293b")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 12.px
                        padding = 32.px
                        textAlign = TextAlign.center
                        color = Color("#94a3b8")
                        fontSize = 14.px
                    }
                    +(if (instances.isEmpty()) {
                        "No credentials of this type have been issued yet."
                    } else {
                        "No wallet instances match \"$searchQuery\"."
                    })
                }
            } else {
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
                    filteredInstances.forEach { inst ->
                        val isExpanded = inst.instanceId in expandedInstanceIds
                        val isLoadingDetail = inst.instanceId in loadingInstanceIds
                        val detail = detailsByInstanceId[inst.instanceId]
                        val revokeAllDisabled = inst.revokedAllAtEpochSeconds != null && inst.activeCredentials == 0

                        div {
                            key = inst.instanceId
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color(if (inst.revokedAllAtEpochSeconds != null) "#7f1d1d" else "#334155"))
                                borderRadius = 12.px
                                padding = 18.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 12.px
                            }

                            // Instance Header
                            div {
                                css {
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.flexStart
                                    flexWrap = FlexWrap.wrap
                                    gap = 12.px
                                }
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 5.px; minWidth = 0.px }
                                    div {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                        span { css { fontSize = 16.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }; +inst.walletName }
                                        renderPill(
                                            text = formatFlowLabel(inst.flowType),
                                            bg = "#0f172a",
                                            fg = "#bfdbfe",
                                            borderColor = "#1e3a8a",
                                        )
                                        if (inst.revokedAllAtEpochSeconds != null) {
                                            renderPill(
                                                text = "Revoked",
                                                bg = "#450a0a",
                                                fg = "#fca5a5",
                                                borderColor = "#dc2626",
                                            )
                                        }
                                    }
                                    span {
                                        css { fontSize = 13.px; color = Color("#e2e8f0") }
                                        +(if (inst.holderName.isNotBlank()) "${inst.holderName} · ${inst.cardTitle}" else inst.cardTitle)
                                    }
                                    div {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap; fontSize = 11.px; color = Color("#94a3b8") }
                                        code {
                                            css { fontFamily = FontFamily.monospace; color = Color("#93c5fd"); wordBreak = WordBreak.breakAll }
                                            +"client_id: ${inst.clientId}"
                                        }
                                        if (inst.clientKeyThumbprint.isNotBlank()) {
                                            code {
                                                css { fontFamily = FontFamily.monospace; color = Color("#94a3b8") }
                                                +"key: ${inst.clientKeyThumbprint.take(12)}…"
                                            }
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap; fontSize = 12.px; color = Color("#cbd5e1") }
                                        span {
                                            +"Last IP: "
                                            code {
                                                css { fontFamily = FontFamily.monospace; color = Color("#e2e8f0") }
                                                +inst.lastClientIp
                                            }
                                        }
                                        if (inst.clientIps.size > 1) {
                                            span {
                                                css { color = Color("#94a3b8"); fontSize = 11.px }
                                                +"(All IPs: ${inst.clientIps.joinToString(", ")})"
                                            }
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap; fontSize = 11.px; color = Color("#94a3b8") }
                                        renderPill(
                                            text = "${inst.activeCredentials} active",
                                            bg = if (inst.activeCredentials > 0) "#064e3b" else "#0f172a",
                                            fg = if (inst.activeCredentials > 0) "#34d399" else "#94a3b8",
                                            borderColor = if (inst.activeCredentials > 0) "#059669" else "#334155",
                                        )
                                        if (inst.revokedCredentials > 0) {
                                            renderPill(
                                                text = "${inst.revokedCredentials} revoked",
                                                bg = "#450a0a",
                                                fg = "#fca5a5",
                                                borderColor = "#dc2626",
                                            )
                                        }
                                        if (inst.expiredCredentials > 0) {
                                            renderPill(
                                                text = "${inst.expiredCredentials} expired",
                                                bg = "#451a03",
                                                fg = "#fcd34d",
                                                borderColor = "#b45309",
                                            )
                                        }
                                        span { +"Total: ${inst.totalCredentials}" }
                                        span { +"Created ${formatIssuedUtcDateTime(inst.createdAtEpochSeconds)}" }
                                        span { +"Last issued ${formatIssuedUtcDateTime(inst.lastIssuedAtEpochSeconds)}" }
                                    }
                                }

                                // Actions
                                div {
                                    css {
                                        display = Display.flex
                                        gap = 8.px
                                        flexWrap = FlexWrap.wrap
                                        onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                                            width = 100.pct
                                        }
                                    }
                                    button {
                                        css {
                                            background = Color("#0f172a")
                                            color = Color("#e2e8f0")
                                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                                            borderRadius = 6.px
                                            padding = Padding(7.px, 12.px)
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                            hover { borderColor = Color("#3b82f6") }
                                        }
                                        onClick = {
                                            if (isExpanded) {
                                                expandedInstanceIds = expandedInstanceIds - inst.instanceId
                                            } else {
                                                expandedInstanceIds = expandedInstanceIds + inst.instanceId
                                                if (inst.instanceId !in detailsByInstanceId) {
                                                    loadInstanceDetail(inst.instanceId)
                                                }
                                            }
                                        }
                                        +(if (isExpanded) {
                                            "Hide credentials"
                                        } else {
                                            "Show ${inst.totalCredentials} credential${if (inst.totalCredentials == 1) "" else "s"}"
                                        })
                                    }

                                    if (confirmRevokeAllInstanceId == inst.instanceId) {
                                        button {
                                            disabled = busyRevokeAllInstanceId == inst.instanceId
                                            css {
                                                background = Color("#dc2626")
                                                color = Color("#ffffff")
                                                border = None.none
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 12.px)
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { revokeAllForInstance(inst.instanceId) }
                                            +(if (busyRevokeAllInstanceId == inst.instanceId) "Revoking…" else "Confirm Revoke All")
                                        }
                                        button {
                                            css {
                                                background = Color("#0f172a")
                                                color = Color("#94a3b8")
                                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 10.px)
                                                fontSize = 12.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { confirmRevokeAllInstanceId = null }
                                            +"Cancel"
                                        }
                                    } else {
                                        button {
                                            disabled = revokeAllDisabled
                                            css {
                                                background = Color("#0f172a")
                                                color = Color(if (revokeAllDisabled) "#64748b" else "#fca5a5")
                                                border = Border(1.px, LineStyle.solid, Color(if (revokeAllDisabled) "#334155" else "#7f1d1d"))
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 12.px)
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = if (revokeAllDisabled) Cursor.default else Cursor.pointer
                                            }
                                            onClick = {
                                                if (!revokeAllDisabled) {
                                                    confirmDeleteInstanceId = null
                                                    confirmRevokeAllInstanceId = inst.instanceId
                                                }
                                            }
                                            +(if (revokeAllDisabled) "All Revoked" else "Revoke All")
                                        }
                                    }

                                    if (confirmDeleteInstanceId == inst.instanceId) {
                                        button {
                                            disabled = busyDeleteInstanceId == inst.instanceId
                                            css {
                                                background = Color("#991b1b")
                                                color = Color("#ffffff")
                                                border = None.none
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 12.px)
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { revokeAndDeleteInstance(inst) }
                                            +(if (busyDeleteInstanceId == inst.instanceId) "Deleting…" else "Confirm Revoke & Delete")
                                        }
                                        button {
                                            css {
                                                background = Color("#0f172a")
                                                color = Color("#94a3b8")
                                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 10.px)
                                                fontSize = 12.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { confirmDeleteInstanceId = null }
                                            +"Cancel"
                                        }
                                    } else {
                                        button {
                                            disabled = busyDeleteInstanceId == inst.instanceId
                                            css {
                                                background = Color("#0f172a")
                                                color = Color("#fca5a5")
                                                border = Border(1.px, LineStyle.solid, Color("#991b1b"))
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 12.px)
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                                hover { background = Color("rgba(153, 27, 27, 0.25)") }
                                            }
                                            onClick = {
                                                confirmRevokeAllInstanceId = null
                                                confirmDeleteInstanceId = inst.instanceId
                                            }
                                            +(if (revokeAllDisabled) "Delete" else "Revoke & Delete")
                                        }
                                    }
                                }
                            }

                            // Expanded Individual Credentials List
                            if (isExpanded) {
                                div {
                                    css {
                                        background = Color("#0f172a")
                                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        borderRadius = 8.px
                                        padding = 12.px
                                        display = Display.flex
                                        flexDirection = FlexDirection.column
                                        gap = 8.px
                                    }
                                    if (isLoadingDetail && detail == null) {
                                        span { css { fontSize = 12.px; color = Color("#94a3b8") }; +"Loading issued credentials…" }
                                    } else if (detail == null || detail.credentials.isEmpty()) {
                                        span { css { fontSize = 12.px; color = Color("#94a3b8") }; +"No individual credential records stored for this instance." }
                                    } else {
                                        detail.credentials.forEach { cred ->
                                            val isRevoked = cred.status == "revoked"
                                            val isExpired = cred.status == "expired"
                                            div {
                                                key = cred.id
                                                css {
                                                    background = Color("#1e293b")
                                                    border = Border(1.px, LineStyle.solid, Color(if (isRevoked) "#7f1d1d" else "#334155"))
                                                    borderRadius = 8.px
                                                    padding = Padding(10.px, 12.px)
                                                    display = Display.flex
                                                    justifyContent = JustifyContent.spaceBetween
                                                    alignItems = AlignItems.center
                                                    flexWrap = FlexWrap.wrap
                                                    gap = 10.px
                                                    fontSize = 12.px
                                                }
                                                div {
                                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                                                    div {
                                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                                        when {
                                                            isRevoked -> renderPill("Revoked", "#450a0a", "#fca5a5", "#dc2626")
                                                            isExpired -> renderPill("Expired", "#451a03", "#fcd34d", "#b45309")
                                                            else -> renderPill("Valid", "#064e3b", "#34d399", "#059669")
                                                        }
                                                        renderPill(
                                                            text = if (cred.isRefresh) "Refresh" else "Initial",
                                                            bg = "#0f172a",
                                                            fg = if (cred.isRefresh) "#c4b5fd" else "#93c5fd",
                                                            borderColor = "#334155",
                                                        )
                                                        code {
                                                            css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color("#94a3b8") }
                                                            +cred.id.take(12)
                                                        }
                                                        span {
                                                            css { color = Color("#e2e8f0") }
                                                            +"IP: "
                                                            code {
                                                                css { fontFamily = FontFamily.monospace; color = Color("#f8fafc") }
                                                                +cred.clientIp
                                                            }
                                                        }
                                                    }
                                                    div {
                                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap; fontSize = 11.px; color = Color("#94a3b8") }
                                                        span { +"Issued ${formatIssuedUtcDateTime(cred.issuedAtEpochSeconds)}" }
                                                        span { +"Expires ${formatIssuedUtcDateTime(cred.expiresAtEpochSeconds)}" }
                                                        cred.revokedAtEpochSeconds?.let {
                                                            span { css { color = Color("#fca5a5") }; +"Revoked ${formatIssuedUtcDateTime(it)}" }
                                                        }
                                                    }
                                                    div {
                                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap; fontSize = 11.px; color = Color("#cbd5e1") }
                                                        val coseNote = if (cred.useLegacyCoseAlg) " (legacy COSE)" else ""
                                                        span { +"IACA: ${cred.iacaRoot} · ${cred.issuerSigningAlg}$coseNote · ${cred.digestAlg}" }
                                                        val statusUri = cred.statusListUri
                                                        val statusId = cred.statusListId
                                                        val statusIdx = cred.statusListIndex
                                                        val idListUri = cred.identifierListUri
                                                        val idListId = cred.identifierListId
                                                        val idHex = cred.identifierListIdentifierHex
                                                        val hasStatusList = statusId != null && statusIdx != null
                                                        val hasIdList = idListId != null && !idHex.isNullOrBlank()
                                                        if (hasStatusList) {
                                                            if (statusUri != null && isSafeStatusListHref(statusUri)) {
                                                                a {
                                                                    href = statusUri
                                                                    target = "_blank".unsafeCast<web.window.WindowTarget>()
                                                                    rel = "noopener noreferrer"
                                                                    css {
                                                                        color = Color("#60a5fa")
                                                                        fontFamily = FontFamily.monospace
                                                                        textDecoration = None.none
                                                                        hover { textDecoration = TextDecoration.underline }
                                                                    }
                                                                    +"$statusId #$statusIdx"
                                                                }
                                                            } else {
                                                                code {
                                                                    css { fontFamily = FontFamily.monospace; color = Color("#94a3b8") }
                                                                    +"$statusId #$statusIdx"
                                                                }
                                                            }
                                                        }
                                                        if (hasIdList) {
                                                            val shortHex = if (idHex!!.length > 12) "${idHex.take(12)}…" else idHex
                                                            if (idListUri != null && isSafeStatusListHref(idListUri)) {
                                                                a {
                                                                    href = idListUri
                                                                    target = "_blank".unsafeCast<web.window.WindowTarget>()
                                                                    rel = "noopener noreferrer"
                                                                    css {
                                                                        color = Color("#60a5fa")
                                                                        fontFamily = FontFamily.monospace
                                                                        textDecoration = None.none
                                                                        hover { textDecoration = TextDecoration.underline }
                                                                    }
                                                                    +"$idListId ($shortHex)"
                                                                }
                                                            } else {
                                                                code {
                                                                    css { fontFamily = FontFamily.monospace; color = Color("#94a3b8") }
                                                                    +"$idListId ($shortHex)"
                                                                }
                                                            }
                                                        }
                                                        if (!hasStatusList && !hasIdList) {
                                                            renderPill("No revocation list", "#0f172a", "#94a3b8", "#334155")
                                                        }
                                                    }
                                                }

                                                val isRevocable = (cred.statusListId != null && cred.statusListIndex != null) ||
                                                    (cred.identifierListId != null && !cred.identifierListIdentifierHex.isNullOrBlank())
                                                if (!isRevoked && isRevocable) {
                                                    div {
                                                        css { display = Display.flex; gap = 6.px; alignItems = AlignItems.center }
                                                        if (confirmRevokeCredId == cred.id) {
                                                            button {
                                                                disabled = busyRevokeCredId == cred.id
                                                                css {
                                                                    background = Color("#dc2626")
                                                                    color = Color("#ffffff")
                                                                    border = None.none
                                                                    borderRadius = 6.px
                                                                    padding = Padding(6.px, 10.px)
                                                                    fontSize = 11.px
                                                                    fontWeight = FontWeight.bold
                                                                    cursor = Cursor.pointer
                                                                }
                                                                onClick = { revokeSingleCredential(inst.instanceId, cred.id) }
                                                                +(if (busyRevokeCredId == cred.id) "Revoking…" else "Confirm")
                                                            }
                                                            button {
                                                                css {
                                                                    background = Color("#0f172a")
                                                                    color = Color("#94a3b8")
                                                                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                                                                    borderRadius = 6.px
                                                                    padding = Padding(6.px, 8.px)
                                                                    fontSize = 11.px
                                                                    cursor = Cursor.pointer
                                                                }
                                                                onClick = { confirmRevokeCredId = null }
                                                                +"Cancel"
                                                            }
                                                        } else {
                                                            button {
                                                                css {
                                                                    background = Color("#0f172a")
                                                                    color = Color("#fca5a5")
                                                                    border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                                                                    borderRadius = 6.px
                                                                    padding = Padding(6.px, 10.px)
                                                                    fontSize = 11.px
                                                                    fontWeight = FontWeight.bold
                                                                    cursor = Cursor.pointer
                                                                    hover { background = Color("rgba(220, 38, 38, 0.15)") }
                                                                }
                                                                onClick = { confirmRevokeCredId = cred.id }
                                                                +"Revoke"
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
                    }
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderPill(
    text: String,
    bg: String,
    fg: String,
    borderColor: String,
) {
    span {
        css {
            fontSize = 10.px
            fontWeight = FontWeight.bold
            padding = Padding(2.px, 8.px)
            borderRadius = 999.px
            background = Color(bg)
            color = Color(fg)
            border = Border(1.px, LineStyle.solid, Color(borderColor))
        }
        +text
    }
}
