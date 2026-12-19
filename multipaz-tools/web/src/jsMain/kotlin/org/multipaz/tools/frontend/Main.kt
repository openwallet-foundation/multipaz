@file:OptIn(kotlin.time.ExperimentalTime::class)
package org.multipaz.tools.frontend

import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import react.FC
import react.create
import react.dom.client.createRoot
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.footer
import react.dom.html.ReactHTML.h1
import react.dom.html.ReactHTML.nav
import react.dom.html.ReactHTML.p
import react.useEffect
import react.useEffectWithCleanup
import react.useState
import web.cssom.*
import web.dom.Element
import org.multipaz.tools.frontend.admin.ServerAdminComponent
import org.multipaz.tools.frontend.issuer.IssuerAuthorizeComponent
import org.multipaz.tools.frontend.issuer.IssuerComponent
import org.multipaz.tools.frontend.verifier.Iso180135VerifierComponent
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerifierComponent
import org.multipaz.tools.frontend.wallet.WebWalletComponent
import org.multipaz.util.Platform

val mainScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

private val SENSITIVE_SHORTLINK_ROUTES = setOf(
    "/pkcs12",
    "/pkcs12-decode",
    "/p12",
    "/key-decoder",
    "/keydecoder",
    "/wallet",
    "/web-wallet",
    "/admin",
    "/issuer/authorize",
)

internal fun isSensitiveShortLinkRoute(pathname: String): Boolean {
    val normalized = pathname.trimEnd('/').lowercase()
    return normalized in SENSITIVE_SHORTLINK_ROUTES ||
        SENSITIVE_SHORTLINK_ROUTES.any { prefix -> normalized.startsWith("$prefix/") }
}

fun main() {
    js("require('./style.css')")
    window.onload = {
        val rootElement = document.getElementById("root") ?: error("No root element found")
        val root = createRoot(rootElement.unsafeCast<Element>())
        if (window.location.pathname.trimEnd('/') == "/issuer/authorize") {
            root.render(IssuerAuthorizeComponent.create())
        } else {
            root.render(App.create())
        }
    }
}

fun pathToTab(path: String): String {
    val normalized = path.trimEnd('/').ifEmpty { "/" }
    return when (normalized) {
        "/cbor" -> "cbor-decode"
        "/cdn" -> "cdn-decode"
        "/mdocDeviceResponse" -> "mdoc-view"
        "/mdocDeviceRequest" -> "device-request-parse"
        "/deviceRequest" -> "device-request-parse"
        "/iso18013-7-annex-c" -> "annex-c-parse"
        "/annexC" -> "annex-c-parse"
        "/verifier" -> "iso18013-5-verifier"
        "/verifier-openid4vp", "/openid4vp-verifier" -> "openid4vp-verifier"
        "/issuer" -> "openid4vci-issuer"
        "/admin" -> "server-admin"
        "/wallet", "/web-wallet" -> "web-wallet"
        "/msoNamespaces" -> "mso-namespaces-view"
        "/sdjwt" -> "sd-jwt-inspect"
        "/compress" -> "compress"
        "/converter" -> "converter"
        "/x509" -> "x509"
        "/asn1" -> "asn1"
        "/cert-converter" -> "x509"
        "/key-decoder" -> "key-decoder"
        "/keyDecoder" -> "key-decoder"
        "/keygen" -> "key-generator"
        "/cert" -> "cert-generator"
        "/pkcs12" -> "pkcs12-decode"
        "/pkcs12-decode" -> "pkcs12-decode"
        "/p12" -> "pkcs12-decode"
        "/ndef" -> "ndef-parse"
        "/event" -> "event-decode"
        "/events" -> "event-decode"
        "/mpzpass" -> "mpzpass-decode"
        "/mpzpass-decode" -> "mpzpass-decode"
        "/mpzpass-create" -> "mpzpass-create"
        "/mpzpass-creator" -> "mpzpass-create"
        "/about" -> "about"
        "/privacy" -> "about"
        "/server-usage" -> "about"
        else -> "cbor-decode"
    }
}

fun tabToPath(tab: String): String {
    return when (tab) {
        "cbor-decode" -> "/cbor"
        "cdn-decode" -> "/cdn"
        "mdoc-view" -> "/mdocDeviceResponse"
        "device-request-parse" -> "/mdocDeviceRequest"
        "annex-c-parse" -> "/iso18013-7-annex-c"
        "iso18013-5-verifier" -> "/verifier"
        "openid4vp-verifier" -> "/verifier-openid4vp"
        "openid4vci-issuer" -> "/issuer"
        "server-admin" -> "/admin"
        "web-wallet" -> "/wallet"
        "mso-namespaces-view" -> "/msoNamespaces"
        "sd-jwt-inspect" -> "/sdjwt"
        "compress" -> "/compress"
        "converter" -> "/converter"
        "x509" -> "/x509"
        "asn1" -> "/asn1"
        "key-decoder" -> "/key-decoder"
        "key-generator" -> "/keygen"
        "cert-generator" -> "/cert"
        "pkcs12-decode" -> "/pkcs12"
        "ndef-parse" -> "/ndef"
        "event-decode" -> "/event"
        "mpzpass-decode" -> "/mpzpass"
        "mpzpass-create" -> "/mpzpass-create"
        "about" -> "/about"
        else -> "/cbor"
    }
}

private data class ToolCategory(
    val id: String,
    val title: String,
    val tabs: List<Pair<String, String>>,
)

private val TOOL_CATEGORIES = listOf(
    ToolCategory("decoders", "Decoders & Parsers", listOf(
        "cbor-decode" to "CBOR Decoder",
        "cdn-decode" to "CDN Decoder",
        "asn1" to "ASN.1 Decoder",
        "ndef-parse" to "NDEF Decoder"
    )),
    ToolCategory("identity", "ISO mdoc & SD-JWT", listOf(
        "openid4vci-issuer" to "Test Issuer",
        "iso18013-5-verifier" to "ISO 18013-5 Verifier",
        "openid4vp-verifier" to "OpenID4VP Verifier",
        "web-wallet" to "Web Wallet",
        "mdoc-view" to "ISO mdoc DeviceResponse Parser",
        "device-request-parse" to "ISO mdoc DeviceRequest Parser",
        "annex-c-parse" to "ISO 18013-7 Annex C Parser",
        "mso-namespaces-view" to "ISO mdoc MSO & IssuerNameSpaces",
        "sd-jwt-inspect" to "SD-JWT Parser"
    )),
    ToolCategory("certs", "Certificates & Keys", listOf(
        "x509" to "X.509 Certificate Decoder",
        "cert-generator" to "X.509 Certificate Generator",
        "key-decoder" to "Key Decoder",
        "key-generator" to "Key Generator",
        "pkcs12-decode" to "PKCS#12 Decoder"
    )),
    ToolCategory("utilities", "Utilities", listOf(
        "compress" to "Compression Tool",
        "converter" to "Format Converter",
        "event-decode" to "Multipaz Event Decoder",
        "mpzpass-decode" to "MpzPass Decoder",
        "mpzpass-create" to "MpzPass Creator"
    )),
)

val App = FC {
    var activeTab by useState(pathToTab(window.location.pathname))
    var activeDropdown by useState<String?>(null)
    var mobileMenuOpen by useState(false)
    var isShortLinkModalOpen by useState(false)
    val (_, setTick) = useState(0)
    val isPhone = useIsCompactViewport(COMPACT_PHONE_BREAKPOINT_PX)

    fun navigateToTab(tabId: String) {
        val targetPath = tabToPath(tabId)
        val urlChanged = window.location.pathname != targetPath ||
            window.location.search.isNotEmpty() ||
            window.location.hash.isNotEmpty()
        if (urlChanged) {
            window.history.pushState(null, "", targetPath)
            if (activeTab == tabId) {
                window.dispatchEvent(org.w3c.dom.events.Event("popstate"))
            }
        }
        activeTab = tabId
        activeDropdown = null
        mobileMenuOpen = false
        window.scrollTo(0.0, 0.0)
    }

    useEffect(activeTab) {
        val currentPath = tabToPath(activeTab)
        if (window.location.pathname != currentPath) {
            val suffix = if (pathToTab(window.location.pathname) == activeTab) {
                window.location.search + window.location.hash
            } else {
                ""
            }
            window.history.replaceState(null, "", currentPath + suffix)
            setTick { it + 1 }
        }
    }

    useEffectWithCleanup(Unit) {
        val listener = {
            setTick { it + 1 }
        }

        val handler: (org.w3c.dom.events.Event) -> Unit = {
            activeTab = pathToTab(window.location.pathname)
            listener()
        }

        onHashChangeListeners.add(listener)
        window.addEventListener("popstate", handler)
        window.addEventListener("hashchange", handler)
        val intervalId = window.setInterval(listener, 100)

        onCleanup {
            window.clearInterval(intervalId)
            window.removeEventListener("popstate", handler)
            window.removeEventListener("hashchange", handler)
            onHashChangeListeners.remove(listener)
        }
    }

    val currentHash = window.location.hash
    val isSensitiveRoute = isSensitiveShortLinkRoute(window.location.pathname) ||
        isSensitiveShortLinkRoute(tabToPath(activeTab))
    val activeToolTitle = TOOL_CATEGORIES.flatMap { it.tabs }.find { it.first == activeTab }?.second
        ?: when (activeTab) {
            "about" -> "How It Works & Server Usage"
            "server-admin" -> "Server Admin"
            else -> "Multipaz Tools"
        }

    div {
        onClick = {
            activeDropdown = null
            mobileMenuOpen = false
        }
        css {
            minHeight = 100.vh
            display = Display.flex
            flexDirection = FlexDirection.column
            background = Color("#0f172a") // slate 900
            color = Color("#f1f5f9") // slate 100
        }

        div {
            key = "short-link-container"
            if (!isSensitiveRoute && currentHash.startsWith("#") && currentHash.length > 1) {
                button {
                    css {
                        position = Position.fixed
                        top = 20.px
                        right = 20.px
                        zIndex = integer(1000)
                        padding = Padding(10.px, 18.px)
                        fontSize = 14.px
                        fontWeight = FontWeight.bold
                        backgroundColor = Color("#2563eb")
                        color = Color("#ffffff")
                        border = None.none
                        borderRadius = 8.px
                        cursor = Cursor.pointer
                        display = Display.flex
                        alignItems = AlignItems.center
                        gap = 8.px
                        boxShadow = BoxShadow(0.px, 4.px, 16.px, Color("rgba(0, 0, 0, 0.5)"))
                        hover {
                            backgroundColor = Color("#1d4ed8")
                        }
                        onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                            top = Auto.auto
                            bottom = 16.px
                            right = 16.px
                            padding = Padding(10.px, 14.px)
                            fontSize = 13.px
                        }
                    }
                    onClick = { event ->
                        event.stopPropagation()
                        if (!isSensitiveRoute) {
                            isShortLinkModalOpen = true
                        }
                    }
                    +"🔗 Create Short Link"
                }
            }
        }

        // Header
        div {
            key = "header"
            css {
                position = Position.relative
                background = Color("linear-gradient(to bottom, #1e293b, #0f172a)")
                borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
                padding = Padding(32.px, 24.px)
                textAlign = TextAlign.center
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = Padding(14.px, 12.px)
                }
            }

            h1 {
                css {
                    fontSize = 3.rem
                    fontWeight = FontWeight.bold
                    margin = Margin(0.px, 0.px, 8.px, 0.px)
                    background = Color("linear-gradient(to right, #60a5fa, #a78bfa)")
                    asDynamic().backgroundClip = "text"
                    asDynamic().WebkitBackgroundClip = "text"
                    color = Color("transparent")
                    onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                        fontSize = 1.65.rem
                        margin = Margin(0.px, 0.px, 4.px, 0.px)
                    }
                }
                +"Multipaz Developer Tools"
            }

            p {
                css {
                    color = Color("#94a3b8")
                    fontSize = 1.1.rem
                    margin = "0px auto".unsafeCast<Margin>()
                    maxWidth = 600.px
                    onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                        fontSize = 0.85.rem
                    }
                }
                +(
                    "Local-first developer tools powered by the Multipaz SDK — " +
                        "CBOR, X.509, cryptographic keys, ISO mdocs, SD-JWT VCs, and more."
                )
            }
        }

        ShortLinkModalComponent {
            isOpen = isShortLinkModalOpen && !isSensitiveRoute
            onClose = { isShortLinkModalOpen = false }
            targetPath = window.location.pathname + window.location.hash
        }

        // Navigation Bar
        if (isPhone) {
            nav {
                key = "nav"
                onClick = { event -> event.stopPropagation() }
                css {
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 10.px
                    padding = Padding(10.px, 12.px)
                    background = Color("#1e293b") // slate 800
                    borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
                }

                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        gap = 8.px
                    }
                    div {
                        css {
                            fontSize = 14.px
                            fontWeight = FontWeight.bold
                            color = Color("#f1f5f9")
                            minWidth = 0.px
                            overflow = Overflow.hidden
                            textOverflow = TextOverflow.ellipsis
                            whiteSpace = WhiteSpace.nowrap
                        }
                        +activeToolTitle
                    }
                    button {
                        css {
                            flexShrink = number(0.0)
                            padding = Padding(8.px, 14.px)
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                            borderRadius = 8.px
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            background = Color(if (mobileMenuOpen) "#2563eb" else "#0f172a")
                            color = Color("#ffffff")
                        }
                        onClick = { event ->
                            event.stopPropagation()
                            mobileMenuOpen = !mobileMenuOpen
                        }
                        +if (mobileMenuOpen) "✕ Close" else "☰ Tools"
                    }
                }

                if (!mobileMenuOpen) {
                    div {
                        css {
                            display = Display.flex
                            gap = 6.px
                            flexWrap = FlexWrap.wrap
                        }
                        listOf(
                            "openid4vci-issuer" to "Issuer",
                            "iso18013-5-verifier" to "ISO 18013-5 Verifier",
                            "openid4vp-verifier" to "OpenID4VP Verifier",
                        ).forEach { (tabId, label) ->
                            val isVerifierActive = activeTab == tabId
                            button {
                                key = "mobile-quick-$tabId"
                                css {
                                    flexGrow = number(1.0)
                                    padding = Padding(6.px, 10.px)
                                    borderRadius = 6.px
                                    border = Border(
                                        1.px,
                                        LineStyle.solid,
                                        Color(if (isVerifierActive) "#3b82f6" else "#334155"),
                                    )
                                    background = Color(if (isVerifierActive) "#1d4ed8" else "#0f172a")
                                    color = Color(if (isVerifierActive) "#ffffff" else "#cbd5e1")
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                onClick = { navigateToTab(tabId) }
                                +label
                            }
                        }
                    }
                }

                if (mobileMenuOpen) {
                    div {
                        css {
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 12.px
                            paddingTop = 8.px
                            borderTop = Border(1.px, LineStyle.solid, Color("#334155"))
                        }
                        for (category in TOOL_CATEGORIES) {
                            div {
                                key = "mobile-cat-${category.id}"
                                css {
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 4.px
                                }
                                div {
                                    css {
                                        fontSize = 11.px
                                        fontWeight = FontWeight.bold
                                        color = Color("#94a3b8")
                                        padding = Padding(2.px, 4.px)
                                    }
                                    +category.title.uppercase()
                                }
                                for ((tabId, tabTitle) in category.tabs) {
                                    val isTabActive = activeTab == tabId
                                    button {
                                        key = "mobile-tab-$tabId"
                                        css {
                                            width = 100.pct
                                            padding = Padding(10.px, 12.px)
                                            textAlign = TextAlign.left
                                            border = None.none
                                            borderRadius = 6.px
                                            cursor = Cursor.pointer
                                            fontSize = 14.px
                                            fontWeight = FontWeight.bold
                                            background = Color(if (isTabActive) "#2563eb" else "#0f172a")
                                            color = Color(if (isTabActive) "#ffffff" else "#cbd5e1")
                                        }
                                        onClick = { navigateToTab(tabId) }
                                        +tabTitle
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            nav {
                key = "nav"
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.center
                    flexWrap = FlexWrap.wrap
                    gap = 24.px
                    padding = Padding(16.px, 24.px)
                    background = Color("#1e293b") // slate 800
                    borderBottom = Border(1.px, LineStyle.solid, Color("#334155"))
                    onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                        gap = 10.px
                        padding = Padding(12.px, 16.px)
                    }
                }

                for (category in TOOL_CATEGORIES) {
                    val isCategoryActive = category.tabs.any { it.first == activeTab }
                    val isOpen = activeDropdown == category.id
                    val anchorRight = category.id == "certs" || category.id == "utilities"

                    div {
                        css {
                            position = Position.relative
                        }

                        button {
                            css {
                                padding = Padding(10.px, 20.px)
                                border = None.none
                                borderRadius = 8.px
                                fontSize = 15.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                                transition = "all 0.2s".unsafeCast<Transition>()
                                if (isCategoryActive) {
                                    background = Color("#3b82f6") // blue 500
                                    color = Color("#ffffff")
                                    boxShadow = BoxShadow(0.px, 4.px, 12.px, Color("rgba(59, 130, 246, 0.3)"))
                                } else {
                                    background = if (isOpen) Color("#334155") else Color("transparent")
                                    color = if (isOpen) Color("#f1f5f9") else Color("#94a3b8")
                                    hover {
                                        background = Color("#334155")
                                        color = Color("#f1f5f9")
                                    }
                                }
                                onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                                    padding = Padding(8.px, 14.px)
                                    fontSize = 14.px
                                }
                            }
                            onClick = { event ->
                                event.stopPropagation()
                                activeDropdown = if (isOpen) null else category.id
                            }
                            +category.title
                            +" ▾"
                        }

                        if (isOpen) {
                            div {
                                css {
                                    position = Position.absolute
                                    top = 100.pct
                                    marginTop = 8.px
                                    if (anchorRight) {
                                        right = 0.px
                                    } else {
                                        left = 0.px
                                    }
                                    zIndex = integer(50)
                                    background = Color("#1e293b")
                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                    borderRadius = 8.px
                                    padding = 8.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 4.px
                                    minWidth = 260.px
                                    maxWidth = 90.vw
                                    boxShadow = BoxShadow(0.px, 10.px, 15.px, Color("rgba(0, 0, 0, 0.5)"))
                                }

                                for ((tabId, tabTitle) in category.tabs) {
                                    val isTabActive = activeTab == tabId
                                    button {
                                        css {
                                            padding = Padding(8.px, 16.px)
                                            textAlign = TextAlign.left
                                            border = None.none
                                            borderRadius = 6.px
                                            cursor = Cursor.pointer
                                            fontSize = 14.px
                                            fontWeight = FontWeight.bold
                                            transition = "all 0.2s".unsafeCast<Transition>()
                                            if (isTabActive) {
                                                background = Color("#2563eb") // blue 600
                                                color = Color("#ffffff")
                                            } else {
                                                background = Color("transparent")
                                                color = Color("#94a3b8")
                                                hover {
                                                    background = Color("#334155")
                                                    color = Color("#f1f5f9")
                                                }
                                            }
                                        }
                                        onClick = {
                                            navigateToTab(tabId)
                                        }
                                        +tabTitle
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Content Area
        div {
            key = "content-area"
            css {
                flexGrow = number(1.0)
                padding = Padding(40.px, 24.px)
                maxWidth = if (
                    activeTab == "iso18013-5-verifier" ||
                    activeTab == "openid4vp-verifier" ||
                    activeTab == "openid4vci-issuer"
                ) 1360.px else 1200.px
                width = 100.pct
                minWidth = 0.px
                margin = "0px auto".unsafeCast<Margin>()
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = Padding(16.px, 12.px)
                }
            }

            when (activeTab) {
                "openid4vci-issuer" -> IssuerComponent { key = "openid4vci-issuer" }
                "server-admin" -> ServerAdminComponent { key = "server-admin" }
                "iso18013-5-verifier" -> Iso180135VerifierComponent { key = "iso18013-5-verifier" }
                "openid4vp-verifier" -> OpenId4VpVerifierComponent { key = "openid4vp-verifier" }
                "web-wallet" -> WebWalletComponent { key = "web-wallet" }
                "cbor-decode" -> CborDecoderComponent { key = "cbor-decode" }
                "cdn-decode" -> CdnDecoderComponent { key = "cdn-decode" }
                "mdoc-view" -> MdocViewerComponent { key = "mdoc-view" }
                "device-request-parse" -> DeviceRequestParserComponent { key = "device-request-parse" }
                "annex-c-parse" -> AnnexCParserComponent { key = "annex-c-parse" }
                "mso-namespaces-view" -> MsoNamespacesViewerComponent { key = "mso-namespaces-view" }
                "sd-jwt-inspect" -> SdJwtInspectorComponent { key = "sd-jwt-inspect" }
                "compress" -> CompressionComponent { key = "compress" }
                "converter" -> ConverterComponent { key = "converter" }
                "x509" -> X509ParserComponent { key = "x509" }
                "asn1" -> Asn1DecoderComponent { key = "asn1" }
                "key-decoder" -> KeyDecoderComponent { key = "key-decoder" }
                "key-generator" -> KeyGeneratorComponent { key = "key-generator" }
                "cert-generator" -> CertGeneratorComponent { key = "cert-generator" }
                "pkcs12-decode" -> Pkcs12DecoderComponent { key = "pkcs12-decode" }
                "ndef-parse" -> NdefParserComponent { key = "ndef-parse" }
                "event-decode" -> EventDecoderComponent { key = "event-decode" }
                "mpzpass-decode" -> MpzPassDecoderComponent { key = "mpzpass-decode" }
                "mpzpass-create" -> MpzPassCreatorComponent { key = "mpzpass-create" }
                "about" -> AboutArchitectureComponent {
                    key = "about"
                    onNavigateTab = { navigateToTab(it) }
                }
            }
        }

        // Footer
        footer {
            css {
                padding = Padding(24.px, 24.px)
                borderTop = Border(1.px, LineStyle.solid, Color("#334155"))
                background = Color("#020617")
                textAlign = TextAlign.center
                color = Color("#64748b")
                fontSize = 14.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = Padding(16.px, 12.px)
                    fontSize = 12.px
                }
            }
            div {
                +(
                    "Multipaz ${Platform.version} — Built with Kotlin Multiplatform; " +
                        "parsing, key generation, and cryptography run locally in your browser."
                    )
            }
            div {
                css {
                    marginTop = 6.px
                    display = Display.flex
                    justifyContent = JustifyContent.center
                    alignItems = AlignItems.center
                    gap = 16.px
                    flexWrap = FlexWrap.wrap
                }
                a {
                    href = "/about"
                    css {
                        color = Color("#60a5fa")
                        textDecoration = None.none
                        fontWeight = FontWeight.bold
                        hover {
                            textDecoration = TextDecoration.underline
                        }
                    }
                    onClick = { event ->
                        event.preventDefault()
                        navigateToTab("about")
                    }
                    +"How it works & what uses the server →"
                }
                a {
                    href = "/admin"
                    css {
                        color = Color("#94a3b8")
                        textDecoration = None.none
                        fontWeight = FontWeight.bold
                        hover {
                            color = Color("#cbd5e1")
                            textDecoration = TextDecoration.underline
                        }
                    }
                    onClick = { event ->
                        event.preventDefault()
                        navigateToTab("server-admin")
                    }
                    +"Server Admin"
                }
            }
        }
    }
}
