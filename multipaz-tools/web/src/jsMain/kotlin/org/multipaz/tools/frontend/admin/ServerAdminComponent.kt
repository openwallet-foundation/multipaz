@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.admin

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.issuer.TrustedWalletDto
import org.multipaz.tools.frontend.issuer.WalletCertSummaryDto
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.buildX509InspectorPath
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.form
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useEffectWithCleanup
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxSizing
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
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.TextDecoration
import web.cssom.WordBreak
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.HTMLInputElement
import web.html.InputType
import web.url.URL
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

private fun formatSexLabel(code: Int?): String? = when (code) {
    0 -> "0 (Not known)"
    1 -> "1 (Male)"
    2 -> "2 (Female)"
    9 -> "9 (Not applicable)"
    else -> code?.toString()
}

private fun formatAgeLabel(birthDateIso: String): String? = try {
    val dob = LocalDate.parse(birthDateIso)
    val today = Clock.System.now().toLocalDateTime(TimeZone.UTC).date
    "Age ${dob.yearsUntil(today)}"
} catch (_: IllegalArgumentException) {
    null
}

private fun formatImageSize(bytes: Int): String =
    if (bytes >= 1024) "${(bytes + 512) / 1024} KB" else "$bytes B"

private fun formatEpochUtcDate(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')}"
}

private fun formatEpochUtcDateTime(epochSec: Long): String {
    val dt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')} " +
        "${dt.hour.toString().padStart(2, '0')}:${dt.minute.toString().padStart(2, '0')} UTC"
}

private val VALID_ADMIN_TABS = setOf("wallets", "identities", "issued")
private fun encodeAdminQueryParam(s: String): String = js("encodeURIComponent(s)") as String

internal fun readAdminTabFromUrl(href: String = window.location.href): String {
    val params = URL(href).searchParams
    return params.get("tab")?.takeIf { it in VALID_ADMIN_TABS } ?: "wallets"
}

internal fun readAdminIssuedTypeFromUrl(href: String = window.location.href): String? {
    if (readAdminTabFromUrl(href) != "issued") return null
    val params = URL(href).searchParams
    return params.get("type")?.takeIf { it.isNotBlank() }
}

internal fun buildAdminRouteUrl(tab: String, issuedTypeId: String? = null): String {
    val normalizedTab = if (tab in VALID_ADMIN_TABS) tab else "wallets"
    return when {
        normalizedTab == "issued" && !issuedTypeId.isNullOrBlank() ->
            "/admin?tab=issued&type=${encodeAdminQueryParam(issuedTypeId)}"
        normalizedTab != "wallets" ->
            "/admin?tab=${encodeAdminQueryParam(normalizedTab)}"
        else ->
            "/admin"
    }
}

/**
 * Password-protected Server Admin dashboard at `/admin` for managing trusted OpenID4VCI wallet
 * attestation and key attestation certificates.
 */
val ServerAdminComponent: FC<Props> = FC {
    var status by useState<AdminStatusDto?>(null)
    var loading by useState(true)
    var error by useState<String?>(null)

    // Login state
    var passwordInput by useState("")
    var signingIn by useState(false)
    var loginError by useState<String?>(null)

    // Navigation tab ("wallets", "identities", or "issued")
    var activeTab by useState(
        if (window.location.pathname.trimEnd('/') == "/admin") readAdminTabFromUrl() else "wallets"
    )
    var selectedIssuedTypeId by useState<String?>(
        if (window.location.pathname.trimEnd('/') == "/admin") readAdminIssuedTypeFromUrl() else null
    )

    // Wallets state
    var wallets by useState<List<TrustedWalletDto>>(emptyList())
    var walletsLoading by useState(false)
    var searchQuery by useState("")
    var modalOpen by useState(false)
    var editingWallet by useState<TrustedWalletDto?>(null)
    var confirmDeleteName by useState<String?>(null)
    var busyDeleteName by useState<String?>(null)

    // System of Record identities state
    var identities by useState<List<AdminIdentityDto>>(emptyList())
    var identitiesLoading by useState(false)
    var identitySearchQuery by useState("")
    var identityModalOpen by useState(false)
    var editingIdentity by useState<AdminIdentityDto?>(null)
    var confirmDeleteIdentityId by useState<String?>(null)
    var busyDeleteIdentityId by useState<String?>(null)
    var imageCacheBust by useState(0)

    // Issued credentials state
    var issuedTypes by useState<List<AdminIssuedCredentialTypeSummaryDto>>(emptyList())
    var issuedTypesLoading by useState(false)

    var toast by useState<String?>(null)

    fun flashToast(message: String) {
        toast = message
        kotlinx.browser.window.setTimeout({ toast = null }, 2500)
    }

    fun loadWallets() {
        walletsLoading = true
        error = null
        mainScope.launch {
            try {
                wallets = AdminApiClient.listWallets()
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    status = AdminStatusDto(enabled = true, authenticated = false)
                    wallets = emptyList()
                    identities = emptyList()
                    issuedTypes = emptyList()
                } else {
                    error = e.message ?: "Failed to load trusted wallets."
                }
            } catch (e: Throwable) {
                error = e.message ?: "Failed to load trusted wallets."
            } finally {
                walletsLoading = false
            }
        }
    }

    fun loadIdentities() {
        identitiesLoading = true
        error = null
        mainScope.launch {
            try {
                identities = AdminApiClient.listIdentities()
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    status = AdminStatusDto(enabled = true, authenticated = false)
                    wallets = emptyList()
                    identities = emptyList()
                    issuedTypes = emptyList()
                } else {
                    error = e.message ?: "Failed to load identities."
                }
            } catch (e: Throwable) {
                error = e.message ?: "Failed to load identities."
            } finally {
                identitiesLoading = false
            }
        }
    }

    fun loadIssuedTypes(surfaceErrors: Boolean = false) {
        issuedTypesLoading = true
        if (surfaceErrors) {
            error = null
        }
        mainScope.launch {
            try {
                issuedTypes = AdminApiClient.listIssuedCredentialTypes()
            } catch (e: AdminApiException) {
                if (e.status == 401) {
                    status = AdminStatusDto(enabled = true, authenticated = false)
                    wallets = emptyList()
                    identities = emptyList()
                    issuedTypes = emptyList()
                } else if (surfaceErrors) {
                    error = e.message ?: "Failed to load issued credentials."
                }
            } catch (e: Throwable) {
                if (surfaceErrors) {
                    error = e.message ?: "Failed to load issued credentials."
                }
            } finally {
                issuedTypesLoading = false
            }
        }
    }

    fun pushAdminRoute(nextTab: String, nextIssuedTypeId: String?) {
        val normalizedTab = if (nextTab in VALID_ADMIN_TABS) nextTab else "wallets"
        val normalizedType = if (normalizedTab == "issued") nextIssuedTypeId?.takeIf { it.isNotBlank() } else null
        activeTab = normalizedTab
        selectedIssuedTypeId = normalizedType
        if (window.location.pathname.trimEnd('/') == "/admin") {
            val target = buildAdminRouteUrl(normalizedTab, normalizedType)
            if (window.location.pathname + window.location.search != target) {
                window.history.pushState(null, "", target)
            }
        }
    }

    useEffect(Unit) {
        mainScope.launch {
            try {
                loading = true
                error = null
                val st = AdminApiClient.getStatus()
                status = st
                if (st.enabled && st.authenticated) {
                    loadWallets()
                    loadIdentities()
                    loadIssuedTypes()
                }
            } catch (e: Throwable) {
                error = e.message ?: "Failed to load Server Admin status."
            } finally {
                loading = false
            }
        }
    }

    useEffectWithCleanup(Unit) {
        val onPopState: (org.w3c.dom.events.Event) -> Unit = {
            if (window.location.pathname.trimEnd('/') == "/admin") {
                activeTab = readAdminTabFromUrl()
                selectedIssuedTypeId = readAdminIssuedTypeFromUrl()
                error = null
            }
        }
        window.addEventListener("popstate", onPopState)
        onCleanup {
            window.removeEventListener("popstate", onPopState)
        }
    }

    if (loading) {
        div {
            css { padding = 40.px; textAlign = TextAlign.center; color = Color("#94a3b8") }
            +"Loading Server Admin…"
        }
        return@FC
    }

    val currentStatus = status
    if (currentStatus == null) {
        div {
            css {
                background = Color("rgba(220, 38, 38, 0.14)")
                border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                borderRadius = 12.px
                padding = 20.px
                color = Color("#fca5a5")
            }
            +(error ?: "Unable to reach /api/admin/status.")
        }
        return@FC
    }

    if (!currentStatus.enabled) {
        div {
            css {
                maxWidth = 560.px
                margin = "40px auto".unsafeCast<web.cssom.Margin>()
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#b45309"))
                borderRadius = 14.px
                padding = 28.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
                textAlign = TextAlign.center
            }
            h2 { css { margin = 0.px; fontSize = 22.px; color = Color("#fbbf24") }; +"Server Admin Disabled" }
            p {
                css { margin = 0.px; fontSize = 14.px; color = Color("#cbd5e1"); lineHeight = number(1.55) }
                +"Server Admin endpoints fail closed because the "
                code { css { fontFamily = FontFamily.monospace; color = Color("#93c5fd") }; +"ADMIN_PASSWORD" }
                +" environment variable is not configured on this server."
            }
            p {
                css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8") }
                +"Set ADMIN_PASSWORD and restart the server to enable trusted wallet management."
            }
        }
        return@FC
    }

    if (!currentStatus.authenticated) {
        div {
            css {
                maxWidth = 440.px
                margin = "48px auto".unsafeCast<web.cssom.Margin>()
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 14.px
                padding = 28.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                h2 { css { margin = 0.px; fontSize = 22.px; color = Color("#f1f5f9") }; +"Server Admin" }
                p {
                    css { margin = 0.px; fontSize = 13.px; color = Color("#94a3b8") }
                    +"Sign in with the server administrator password to manage trusted OpenID4VCI wallet certificates."
                }
            }
            form {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 12.px }
                onSubmit = { e ->
                    e.preventDefault()
                    if (!signingIn && passwordInput.isNotEmpty()) {
                        signingIn = true
                        loginError = null
                        mainScope.launch {
                            try {
                                val next = AdminApiClient.login(passwordInput)
                                passwordInput = ""
                                status = next
                                loadWallets()
                                loadIdentities()
                                loadIssuedTypes()
                            } catch (ex: Throwable) {
                                loginError = ex.message ?: "Sign in failed."
                            } finally {
                                signingIn = false
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    label {
                        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                        +"Admin Password"
                    }
                    input {
                        type = "password".unsafeCast<InputType>()
                        value = passwordInput
                        asDynamic().autoComplete = "current-password"
                        placeholder = "Enter ADMIN_PASSWORD"
                        css {
                            background = Color("#0f172a")
                            color = Color("#f1f5f9")
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                            borderRadius = 8.px
                            padding = Padding(10.px, 12.px)
                            fontSize = 14.px
                        }
                        onChange = { passwordInput = it.target.unsafeCast<HTMLInputElement>().value }
                    }
                }
                if (loginError != null) {
                    div {
                        css {
                            background = Color("rgba(220, 38, 38, 0.15)")
                            border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                            borderRadius = 8.px
                            padding = Padding(8.px, 12.px)
                            fontSize = 13.px
                            color = Color("#fca5a5")
                        }
                        +loginError!!
                    }
                }
                button {
                    type = "submit".unsafeCast<web.html.ButtonType>()
                    disabled = signingIn || passwordInput.isEmpty()
                    css {
                        background = Color("#2563eb")
                        color = Color("#ffffff")
                        border = None.none
                        borderRadius = 8.px
                        padding = Padding(11.px, 16.px)
                        fontSize = 14.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                        hover { background = Color("#1d4ed8") }
                    }
                    +(if (signingIn) "Signing in…" else "Sign In")
                }
            }
        }
        return@FC
    }

    val filteredWallets = if (searchQuery.isBlank()) {
        wallets
    } else {
        val q = searchQuery.trim().lowercase()
        wallets.filter {
            it.name.lowercase().contains(q) ||
                it.walletAttestationCert.subject.lowercase().contains(q) ||
                it.keyAttestationCert.subject.lowercase().contains(q)
        }
    }

    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 20.px }

        if (toast != null) {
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
                +"✓ $toast"
            }
        }

        // Dashboard Header
        div {
            css {
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 12.px
                padding = 20.px
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 12.px
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap }
                    h2 { css { margin = 0.px; fontSize = 22.px; color = Color("#f1f5f9") }; +"Server Admin" }
                    span {
                        css {
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            padding = Padding(3.px, 10.px)
                            borderRadius = 999.px
                            background = Color("#064e3b")
                            color = Color("#34d399")
                            border = Border(1.px, LineStyle.solid, Color("#059669"))
                        }
                        +"Authenticated"
                    }
                }
                if (currentStatus.expiresAtEpochSeconds != null) {
                    span {
                        css { fontSize = 12.px; color = Color("#94a3b8") }
                        +"Session expires ${formatEpochUtcDateTime(currentStatus.expiresAtEpochSeconds)}"
                    }
                }
            }
            button {
                css {
                    background = Color("#0f172a")
                    color = Color("#e2e8f0")
                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                    borderRadius = 8.px
                    padding = Padding(9.px, 16.px)
                    fontSize = 13.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                    hover { borderColor = Color("#ef4444"); color = Color("#fca5a5") }
                }
                onClick = {
                    mainScope.launch {
                        AdminApiClient.logout()
                        wallets = emptyList()
                        identities = emptyList()
                        issuedTypes = emptyList()
                        status = AdminStatusDto(enabled = true, authenticated = false)
                    }
                }
                +"Sign Out"
            }
        }

        // Active Tab Bar
        div {
            css {
                display = Display.flex
                borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
                gap = 4.px
                flexWrap = FlexWrap.wrap
            }
            listOf(
                "wallets" to "Wallets (${wallets.size})",
                "identities" to "System of Record (${identities.size})",
                "issued" to "Issued Credentials (${issuedTypes.sumOf { it.totalCredentials }})",
            ).forEach { (tabId, tabLabel) ->
                val isSelected = activeTab == tabId
                button {
                    key = tabId
                    css {
                        background = Color("transparent")
                        border = None.none
                        borderBottom = Border(2.px, LineStyle.solid, Color(if (isSelected) "#3b82f6" else "transparent"))
                        color = Color(if (isSelected) "#f1f5f9" else "#94a3b8")
                        padding = Padding(10.px, 18.px)
                        fontSize = 14.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = {
                        pushAdminRoute(tabId, null)
                        error = null
                        if (tabId == "issued") {
                            loadIssuedTypes(surfaceErrors = true)
                        }
                    }
                    +tabLabel
                }
            }
        }

        if (activeTab == "wallets") {
            // Toolbar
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
                    value = searchQuery
                    placeholder = "Filter wallets by name or subject…"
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
                    onChange = { searchQuery = it.target.unsafeCast<HTMLInputElement>().value }
                }
                button {
                    css {
                        background = Color("#2563eb")
                        color = Color("#ffffff")
                        border = None.none
                        borderRadius = 8.px
                        padding = Padding(10.px, 18.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                        hover { background = Color("#1d4ed8") }
                    }
                    onClick = { editingWallet = null; modalOpen = true }
                    +"+ Add Wallet"
                }
            }

            if (error != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.14)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 14.px)
                        fontSize = 13.px
                        color = Color("#fca5a5")
                    }
                    +error!!
                }
            }

            if (walletsLoading) {
                div {
                    css { color = Color("#94a3b8"); fontSize = 13.px; padding = 16.px }
                    +"Loading registered wallets…"
                }
            } else if (filteredWallets.isEmpty()) {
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
                    +(if (wallets.isEmpty()) {
                        "No trusted wallets registered yet. Click \"+ Add Wallet\" to authorize a wallet."
                    } else {
                        "No wallets match \"$searchQuery\"."
                    })
                }
            } else {
                val now = Clock.System.now()
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
                    filteredWallets.forEach { wallet ->
                        div {
                            key = wallet.name
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 18.px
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
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                    h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +wallet.name }
                                    span {
                                        css { fontSize = 11.px; color = Color("#94a3b8") }
                                        +"Updated ${formatEpochUtcDateTime(wallet.updatedAtEpochSeconds)}"
                                    }
                                }
                                div {
                                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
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
                                        onClick = { editingWallet = wallet; modalOpen = true }
                                        +"Edit"
                                    }
                                    if (confirmDeleteName == wallet.name) {
                                        button {
                                            disabled = busyDeleteName == wallet.name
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
                                            onClick = {
                                                busyDeleteName = wallet.name
                                                error = null
                                                mainScope.launch {
                                                    try {
                                                        AdminApiClient.deleteWallet(wallet.name)
                                                        wallets = wallets.filterNot { it.name == wallet.name }
                                                        confirmDeleteName = null
                                                        flashToast("Removed ${wallet.name}")
                                                    } catch (e: Throwable) {
                                                        error = e.message ?: "Failed to remove wallet."
                                                    } finally {
                                                        busyDeleteName = null
                                                    }
                                                }
                                            }
                                            +(if (busyDeleteName == wallet.name) "Removing…" else "Confirm Remove")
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
                                            onClick = { confirmDeleteName = null }
                                            +"Cancel"
                                        }
                                    } else {
                                        button {
                                            css {
                                                background = Color("#0f172a")
                                                color = Color("#fca5a5")
                                                border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                                                borderRadius = 6.px
                                                padding = Padding(7.px, 12.px)
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                                hover { background = Color("rgba(220, 38, 38, 0.15)") }
                                            }
                                            onClick = { confirmDeleteName = wallet.name }
                                            +"Remove"
                                        }
                                    }
                                }
                            }

                            div {
                                css {
                                    display = Display.grid
                                    gridTemplateColumns = "repeat(auto-fit, minmax(260px, 1fr))".unsafeCast<GridTemplateColumns>()
                                    gap = 12.px
                                    onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                                        gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                                    }
                                }
                                renderWalletCertBox("Wallet Attestation Cert", wallet.walletAttestationCert, now)
                                renderWalletCertBox("Key Attestation Cert", wallet.keyAttestationCert, now)
                            }
                        }
                    }
                }
            }
        } else if (activeTab == "issued") {
            // ==================== ISSUED CREDENTIALS TAB ====================
            if (error != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.14)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 14.px)
                        fontSize = 13.px
                        color = Color("#fca5a5")
                    }
                    +error!!
                }
            }
            IssuedCredentialsTabComponent {
                typeSummaries = issuedTypes
                typesLoading = issuedTypesLoading
                selectedTypeId = selectedIssuedTypeId
                onSelectType = { typeId -> pushAdminRoute("issued", typeId) }
                onRefreshTypes = { loadIssuedTypes(surfaceErrors = true) }
                onUnauthorized = {
                    status = AdminStatusDto(enabled = true, authenticated = false)
                    wallets = emptyList()
                    identities = emptyList()
                    issuedTypes = emptyList()
                }
                onToast = { flashToast(it) }
            }
        } else {
            // ==================== SYSTEM OF RECORD TAB ====================
            val filteredIdentities = if (identitySearchQuery.isBlank()) {
                identities
            } else {
                val q = identitySearchQuery.trim().lowercase()
                identities.filter {
                    val p = it.profile
                    it.id.lowercase().contains(q) ||
                        it.displayName.lowercase().contains(q) ||
                        p.birthDate.lowercase().contains(q) ||
                        p.birthPlace.lowercase().contains(q) ||
                        p.personIdentifier.lowercase().contains(q) ||
                        p.address.formatted.lowercase().contains(q)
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
                    value = identitySearchQuery
                    placeholder = "Filter identities by name, id, or attribute…"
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
                    onChange = { identitySearchQuery = it.target.unsafeCast<HTMLInputElement>().value }
                }
                button {
                    css {
                        background = Color("#2563eb")
                        color = Color("#ffffff")
                        border = None.none
                        borderRadius = 8.px
                        padding = Padding(10.px, 18.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                        hover { background = Color("#1d4ed8") }
                    }
                    onClick = { editingIdentity = null; identityModalOpen = true }
                    +"+ Add Identity"
                }
            }

            if (error != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.14)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 14.px)
                        fontSize = 13.px
                        color = Color("#fca5a5")
                    }
                    +error!!
                }
            }

            if (identitiesLoading) {
                div {
                    css { color = Color("#94a3b8"); fontSize = 13.px; padding = 16.px }
                    +"Loading System of Record identities…"
                }
            } else if (filteredIdentities.isEmpty()) {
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
                    +"No identities match \"$identitySearchQuery\"."
                }
            } else {
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
                    filteredIdentities.forEach { person ->
                        val p = person.profile
                        val birthDate = p.birthDate.takeIf { it.isNotBlank() }
                        val ageLabel = birthDate?.let { formatAgeLabel(it) }
                        val nationalities = p.nationality.joinToString(", ").takeIf { it.isNotBlank() }

                        div {
                            key = person.id
                            css {
                                background = Color("#1e293b")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 18.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 14.px
                            }

                            // Header row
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
                                    if (person.portraitUrl != null) {
                                        img {
                                            src = "${person.portraitUrl}?v=$imageCacheBust"
                                            alt = person.displayName
                                            css {
                                                width = 48.px
                                                height = 48.px
                                                borderRadius = 999.px
                                                objectFit = ObjectFit.cover
                                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                            }
                                        }
                                    } else {
                                        div {
                                            css {
                                                width = 48.px
                                                height = 48.px
                                                borderRadius = 999.px
                                                background = Color("#0f172a")
                                                border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                                display = Display.flex
                                                alignItems = AlignItems.center
                                                justifyContent = JustifyContent.center
                                                color = Color("#64748b")
                                                fontSize = 11.px
                                            }
                                            +"N/A"
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                        div {
                                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                            h3 { css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }; +person.displayName }
                                            code {
                                                css {
                                                    fontFamily = FontFamily.monospace
                                                    fontSize = 11.px
                                                    color = Color("#93c5fd")
                                                    background = Color("#0f172a")
                                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                                    borderRadius = 6.px
                                                    padding = Padding(2.px, 7.px)
                                                }
                                                +person.id
                                            }
                                            span {
                                                css {
                                                    fontSize = 10.px
                                                    fontWeight = FontWeight.bold
                                                    padding = Padding(2.px, 8.px)
                                                    borderRadius = 999.px
                                                    background = Color(if (person.builtIn) "#1e3a8a" else "#064e3b")
                                                    color = Color(if (person.builtIn) "#bfdbfe" else "#34d399")
                                                }
                                                +(if (person.builtIn) "Built-in" else "Custom")
                                            }
                                        }
                                        div {
                                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap; fontSize = 12.px; color = Color("#94a3b8") }
                                            if (ageLabel != null) {
                                                span { +ageLabel }
                                            }
                                            if (person.portraitMediaType != null) {
                                                span {
                                                    +"Portrait: ${person.portraitMediaType} · ${formatImageSize(person.portraitByteSize)}"
                                                }
                                            }
                                            span {
                                                +"All 10 credential types ready"
                                            }
                                        }
                                    }
                                }

                                // Actions (custom identities can be edited/deleted; built-ins are read-only)
                                if (!person.builtIn) {
                                    div {
                                        css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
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
                                            onClick = { editingIdentity = person; identityModalOpen = true }
                                            +"Edit"
                                        }
                                        if (confirmDeleteIdentityId == person.id) {
                                            button {
                                                disabled = busyDeleteIdentityId == person.id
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
                                                onClick = {
                                                    busyDeleteIdentityId = person.id
                                                    error = null
                                                    mainScope.launch {
                                                        try {
                                                            AdminApiClient.deleteIdentity(person.id)
                                                            identities = identities.filterNot { it.id == person.id }
                                                            confirmDeleteIdentityId = null
                                                            flashToast("Removed ${person.displayName}")
                                                        } catch (e: Throwable) {
                                                            error = e.message ?: "Failed to remove identity."
                                                        } finally {
                                                            busyDeleteIdentityId = null
                                                        }
                                                    }
                                                }
                                                +(if (busyDeleteIdentityId == person.id) "Removing…" else "Confirm Remove")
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
                                                onClick = { confirmDeleteIdentityId = null }
                                                +"Cancel"
                                            }
                                        } else {
                                            button {
                                                css {
                                                    background = Color("#0f172a")
                                                    color = Color("#fca5a5")
                                                    border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                                                    borderRadius = 6.px
                                                    padding = Padding(7.px, 12.px)
                                                    fontSize = 12.px
                                                    fontWeight = FontWeight.bold
                                                    cursor = Cursor.pointer
                                                    hover { background = Color("rgba(220, 38, 38, 0.15)") }
                                                }
                                                onClick = { confirmDeleteIdentityId = person.id }
                                                +"Remove"
                                            }
                                        }
                                    }
                                }
                            }

                            // Signature + Core Attributes
                            div {
                                css {
                                    display = Display.grid
                                    gridTemplateColumns = "repeat(auto-fit, minmax(220px, 1fr))".unsafeCast<GridTemplateColumns>()
                                    gap = 10.px
                                    background = Color("#0f172a")
                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                    borderRadius = 8.px
                                    padding = 12.px
                                }
                                renderCoreAttrCell("given_name", p.givenName)
                                renderCoreAttrCell("family_name", p.familyName)
                                p.givenNameUnicode.takeIf { it.isNotBlank() }?.let { renderCoreAttrCell("given_name_unicode", it) }
                                p.familyNameUnicode.takeIf { it.isNotBlank() }?.let { renderCoreAttrCell("family_name_unicode", it) }
                                renderCoreAttrCell("birth_date", birthDate)
                                renderCoreAttrCell("sex", formatSexLabel(p.sex))
                                renderCoreAttrCell("birth_place", p.birthPlace)
                                renderCoreAttrCell("nationality", nationalities)
                                renderCoreAttrCell("person_identifier", p.personIdentifier)
                                renderCoreAttrCell("portrait_capture_date", p.portraitCaptureDate)
                                renderCoreAttrCell("address.formatted", p.address.formatted)
                                renderCoreAttrCell("height", p.height?.let { "$it cm" })
                                renderCoreAttrCell("weight", p.weight?.let { "$it kg" })
                                renderCoreAttrCell("eye_colour", p.eyeColour)
                                renderCoreAttrCell("hair_colour", p.hairColour)
                                renderCoreAttrCell(
                                    "organ_donor",
                                    when (p.organDonor) {
                                        1 -> "1 (Yes)"
                                        0 -> "0 (No)"
                                        else -> null
                                    },
                                )
                                if (person.signatureUrl != null) {
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                                        span {
                                            css { fontFamily = FontFamily.monospace; fontSize = 10.px; color = Color("#94a3b8") }
                                            +"signature_usual_mark"
                                        }
                                        img {
                                            src = "${person.signatureUrl}?v=$imageCacheBust"
                                            alt = "${person.displayName} signature"
                                            css {
                                                height = 48.px
                                                maxWidth = 180.px
                                                objectFit = ObjectFit.contain
                                                background = Color("#ffffff")
                                                borderRadius = 6.px
                                                padding = 3.px
                                                boxSizing = BoxSizing.borderBox
                                                border = Border(1.px, LineStyle.solid, Color("#475569"))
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

    WalletCertModalComponent {
        isOpen = modalOpen
        existingWallet = editingWallet
        onClose = { modalOpen = false; editingWallet = null }
        onSaved = { saved ->
            val oldName = editingWallet?.name
            wallets = if (oldName == null) {
                (wallets + saved).sortedBy { it.name.lowercase() }
            } else {
                wallets.map { if (it.name == oldName) saved else it }.sortedBy { it.name.lowercase() }
            }
            modalOpen = false
            editingWallet = null
            flashToast(if (oldName == null) "Added ${saved.name}" else "Updated ${saved.name}")
        }
    }

    IdentityModalComponent {
        isOpen = identityModalOpen
        existingIdentity = editingIdentity
        onClose = { identityModalOpen = false; editingIdentity = null }
        onSaved = { saved ->
            val oldId = editingIdentity?.id
            identities = if (oldId == null) {
                (identities + saved).let { all ->
                    all.filter { it.builtIn } + all.filterNot { it.builtIn }.sortedBy { it.displayName.lowercase() }
                }
            } else {
                identities.map { if (it.id == oldId) saved else it }.let { all ->
                    all.filter { it.builtIn } + all.filterNot { it.builtIn }.sortedBy { it.displayName.lowercase() }
                }
            }
            imageCacheBust += 1
            identityModalOpen = false
            editingIdentity = null
            flashToast(if (oldId == null) "Added ${saved.displayName}" else "Updated ${saved.displayName}")
        }
    }
}

private fun ChildrenBuilder.renderCoreAttrCell(keyLabel: String, value: String?) {
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px; minWidth = 0.px }
        span {
            css { fontFamily = FontFamily.monospace; fontSize = 10.px; color = Color("#94a3b8") }
            +keyLabel
        }
        span {
            css {
                fontSize = 12.px
                color = Color(if (value.isNullOrBlank()) "#64748b" else "#e2e8f0")
                wordBreak = WordBreak.breakWord
            }
            +(value?.takeIf { it.isNotBlank() } ?: "—")
        }
    }
}

private fun ChildrenBuilder.renderWalletCertBox(
    labelText: String,
    cert: WalletCertSummaryDto,
    now: Instant,
) {
    val notAfter = Instant.fromEpochSeconds(cert.notAfterEpochSeconds)
    val isExpired = notAfter < now
    val isExpiringSoon = !isExpired && (notAfter - now) < 30.days
    div {
        css {
            background = Color("#0f172a")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 8.px
            padding = 12.px
            boxSizing = BoxSizing.borderBox
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
            fontSize = 12.px
        }
        div {
            css {
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                gap = 6.px
                flexWrap = FlexWrap.wrap
            }
            span { css { fontWeight = FontWeight.bold; color = Color("#cbd5e1") }; +labelText }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px }
                if (isExpired) {
                    span {
                        css {
                            fontSize = 10.px; fontWeight = FontWeight.bold
                            padding = Padding(2.px, 6.px); borderRadius = 999.px
                            background = Color("#7f1d1d"); color = Color("#fca5a5")
                        }
                        +"Expired"
                    }
                } else if (isExpiringSoon) {
                    span {
                        css {
                            fontSize = 10.px; fontWeight = FontWeight.bold
                            padding = Padding(2.px, 6.px); borderRadius = 999.px
                            background = Color("#78350f"); color = Color("#fcd34d")
                        }
                        +"Expiring Soon"
                    }
                }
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
        span { css { color = Color("#e2e8f0") }; +"CN=${cert.subjectCommonName}" }
        span { css { color = Color("#94a3b8") }; +"${cert.algorithm} · Valid until ${formatEpochUtcDate(cert.notAfterEpochSeconds)}" }
        code {
            css {
                fontFamily = FontFamily.monospace
                fontSize = 10.px
                color = Color("#64748b")
                wordBreak = WordBreak.breakAll
            }
            +"SHA-256: ${cert.sha256Fingerprint}"
        }
    }
}
