@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.wallet

import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.claim.Claim
import org.multipaz.credential.Credential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.Pkcs12WrongPassphraseException
import org.multipaz.document.Document
import org.multipaz.presentment.PresentmentRequest
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.availableSigningAlgorithmOptions
import org.multipaz.tools.frontend.loadPkcs12File
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.VerifierColors
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useEffect
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.blob.Blob
import web.blob.BlobPropertyBag
import web.cssom.AlignItems
import web.cssom.Auto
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
import web.cssom.None
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.HTMLAnchorElement
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.HTMLTextAreaElement
import web.html.InputType
import web.url.URL
import kotlin.time.Instant

private data class WalletDocumentCardState(
    val document: Document,
    val credentials: List<Credential>,
    val claims: List<Claim>,
    val portraitDataUri: String?,
)

private val WEB_PLUS_SCHEMES = listOf(
    "web+mdoc" to "mdoc://",
    "web+openid4vp" to "openid4vp://",
    "web+openidvp" to "openidvp://",
    "web+mdocreader" to "mdocreader:",
)

/**
 * Top-level component for the opt-in client-side Web Wallet (`/wallet`).
 *
 * Strictly inert while disabled: zero IndexedDB instances (`MultipazWebWallet`), keys,
 * or network calls are performed until the user explicitly enables the wallet.
 */
val WebWalletComponent = FC<Props> {
    var walletEnabled by useState { WebWalletBridge.isWebWalletEnabled() }
    var externalRelayEnabled by useState { WebWalletBridge.isExternalRelayEnabled() }
    var runtime by useState<WebWalletRuntime?>(null)
    var presentmentSource by useState<SimplePresentmentSource?>(null)
    var loadingRuntime by useState(false)
    var initError by useState<String?>(null)

    var activeSection by useState("documents") // "documents", "present", "settings"
    var presentMode by useState("uri") // "uri", "ble"
    var docCards by useState<List<WalletDocumentCardState>>(emptyList())
    var expandedDocIds by useState<Set<String>>(emptySet())
    var showAddDocModal by useState(false)

    var pendingUri by useState<String?>(null)
    var pendingReaderQrUri by useState<String?>(null)
    var pendingConsent by useState<PendingWalletConsentRequest?>(null)

    var eventLogs by useState<List<String>>(emptyList())
    var httpTraces by useState<List<WalletHttpTraceEntry>>(emptyList())
    var showLogs by useState(false)

    // Issuer / Settings state
    var iacaSummary by useState<WalletIacaSummary?>(null)
    var readerRoots by useState<List<WalletReaderRootEntry>>(emptyList())
    var iacaBanner by useState<String?>(null)
    var iacaError by useState<String?>(null)
    val iacaAlgOptions = availableSigningAlgorithmOptions()
    var generatedIacaName by useState("Browser Generated Test IACA")
    var selectedIacaAlgorithm by useState(
        iacaAlgOptions.firstOrNull { it.algorithm == Algorithm.ESP384 }?.algorithm
            ?: iacaAlgOptions.firstOrNull()?.algorithm
            ?: Algorithm.ESP384
    )
    var importCertPem by useState("")
    var importKeyPem by useState("")
    var importDisplayName by useState("")
    var pendingPkcs12Bytes by useState<ByteArray?>(null)
    var pkcs12Passphrase by useState("")
    var newReaderRootName by useState("")
    var newReaderRootPem by useState("")
    var readerTrustError by useState<String?>(null)
    var protocolHandlerNotice by useState<String?>(null)
    var confirmWipeOpen by useState(false)
    var wiping by useState(false)

    val pendingConsentRef = useRef<PendingWalletConsentRequest>(null)
    useEffect(pendingConsent) {
        pendingConsentRef.current = pendingConsent
    }

    fun appendLog(message: String) {
        val ts = kotlin.time.Clock.System.now().toLocalDateTime(TimeZone.currentSystemDefault()).time
        val formatted = "[${ts.hour.toString().padStart(2, '0')}:" +
            "${ts.minute.toString().padStart(2, '0')}:" +
            "${ts.second.toString().padStart(2, '0')}] $message"
        eventLogs = (listOf(formatted) + eventLogs).take(120)
    }

    fun routeIncomingUri(uri: String) {
        val kind = try {
            WebWalletBridge.classifyWalletUri(uri)
        } catch (_: IllegalArgumentException) {
            return
        }
        activeSection = "present"
        if (kind == WalletUriKind.MDOC_READER_QR) {
            presentMode = "ble"
            pendingReaderQrUri = uri
        } else {
            presentMode = "uri"
            pendingUri = uri
        }
    }

    suspend fun reloadDocuments(rt: WebWalletRuntime) {
        val docIds = rt.documentStore.listDocumentIds()
        val loaded = mutableListOf<WalletDocumentCardState>()
        for (id in docIds) {
            val doc = rt.documentStore.lookupDocument(id) ?: continue
            val creds = doc.getCredentials()
            val allClaims = mutableListOf<Claim>()
            for (cred in creds) {
                try {
                    allClaims += cred.getClaims(rt.documentTypeRepository)
                } catch (_: Exception) {
                }
            }
            val portrait = allClaims.firstNotNullOfOrNull { extractPortraitDataUri(it) }
            loaded += WalletDocumentCardState(
                document = doc,
                credentials = creds,
                claims = allClaims,
                portraitDataUri = portrait,
            )
        }
        docCards = loaded
    }

    // Cross-tab listener & incoming URI consumption (only active when enabled)
    useEffectWithCleanup(walletEnabled) {
        val unsubscribe = WebWalletBridge.subscribe(
            onEnabledChanged = { nextEnabled ->
                walletEnabled = nextEnabled
            },
            onHandoffUri = { uri ->
                if (WebWalletBridge.isWebWalletEnabled()) {
                    routeIncomingUri(uri)
                }
            },
        )
        if (walletEnabled) {
            window.name = "multipaz-tools-web-wallet"
            val handlerUri = WebWalletBridge.extractHandlerUriFromSearch(window.location.search)
            if (handlerUri != null) {
                try {
                    window.history.replaceState(null, "", window.location.pathname)
                } catch (_: Exception) {
                }
                routeIncomingUri(handlerUri)
            } else {
                WebWalletBridge.consumePendingHandoffUri()?.let(::routeIncomingUri)
            }
        }
        onCleanup {
            unsubscribe()
        }
    }

    // Lazy runtime lifecycle: ONLY initializes IndexedDB/WebWalletRuntime when walletEnabled == true.
    useEffectWithCleanup(walletEnabled) {
        if (!walletEnabled) {
            pendingConsentRef.current?.deferred?.complete(null)
            pendingConsent = null
            runtime?.close()
            runtime = null
            presentmentSource = null
            docCards = emptyList()
            iacaSummary = null
            readerRoots = emptyList()
            loadingRuntime = false
            return@useEffectWithCleanup
        }

        var disposed = false
        var localRuntime: WebWalletRuntime? = null
        loadingRuntime = true
        initError = null

        mainScope.launch {
            try {
                val created = WebWalletRuntime.create()
                if (disposed) {
                    created.close()
                    return@launch
                }
                localRuntime = created
                val source = created.createPresentmentSource { requester, trustedIdentity, data, preselected, onFocus ->
                    val deferred = CompletableDeferred<PresentmentSelection?>()
                    val isPlaintextCrossOriginDirectPost = when (val req = data.request) {
                        is PresentmentRequest.OpenID4VP -> {
                            val mode = req.request["response_mode"]?.jsonPrimitive?.contentOrNull
                            val responseUri = req.request["response_uri"]?.jsonPrimitive?.contentOrNull
                            val isCrossOrigin = responseUri != null && try {
                                normalizeHttpOrigin(responseUri) != normalizeHttpOrigin(window.location.origin)
                            } catch (_: Exception) {
                                false
                            }
                            mode == "direct_post" && isCrossOrigin
                        }
                        else -> false
                    }
                    pendingConsent = PendingWalletConsentRequest(
                        requester = requester,
                        trustedRequesterIdentity = trustedIdentity,
                        presentmentData = data,
                        preselectedDocuments = preselected,
                        onDocumentsInFocus = onFocus,
                        isPlaintextRelayedDirectPost = isPlaintextCrossOriginDirectPost,
                        deferred = deferred,
                    )
                    try {
                        deferred.await()
                    } catch (e: CancellationException) {
                        deferred.complete(null)
                        throw e
                    } finally {
                        if (pendingConsentRef.current?.deferred === deferred) {
                            pendingConsent = null
                        }
                    }
                }
                runtime = created
                presentmentSource = source
                iacaSummary = created.getActiveIacaSummary()
                readerRoots = created.getReaderRootEntries()
                reloadDocuments(created)
                appendLog(
                    "Web Wallet initialized (${created.documentStore.listDocumentIds().size} documents, " +
                        "active IACA: ${created.getActiveIacaSummary().displayName})."
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!disposed) {
                    initError = e.message ?: "Failed to initialize Web Wallet runtime"
                }
            } finally {
                if (!disposed) {
                    loadingRuntime = false
                }
            }
        }

        onCleanup {
            disposed = true
            pendingConsentRef.current?.deferred?.complete(null)
            pendingConsent = null
            localRuntime?.close()
            runtime = null
            presentmentSource = null
        }
    }

    if (!walletEnabled) {
        renderDisabledLandingCard(
            onEnable = {
                WebWalletBridge.setWebWalletEnabled(true)
                walletEnabled = true
            },
        )
        return@FC
    }

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 18.px
        }

        // Top Header & Navigation
        div {
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 12.px
                padding = 18.px
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 12.px
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap }
                    h2 {
                        css { margin = 0.px; fontSize = 20.px; color = Color("#ffffff") }
                        +"Multipaz Web Wallet"
                    }
                    span {
                        css {
                            background = Color("#064e3b")
                            color = Color(VerifierColors.EMERALD_400)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_600))
                            borderRadius = 999.px
                            padding = Padding(2.px, 10.px)
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +"Local Client-Side (IndexedDB: $WALLET_DB_NAME)"
                    }
                    span {
                        css {
                            background = Color("#451a03")
                            color = Color(VerifierColors.AMBER_400)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                            borderRadius = 999.px
                            padding = Padding(2.px, 10.px)
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +"Test Credentials Only"
                    }
                }
                iacaSummary?.let { summary ->
                    span {
                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                        +"Active IACA: ${summary.displayName} (${summary.algorithmLabel}, SKI ${summary.skiHex.take(16)}...)"
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                listOf(
                    "documents" to "Documents (${docCards.size})",
                    "present" to "Present",
                    "settings" to "Issuer & Settings",
                ).forEach { (id, title) ->
                    val active = activeSection == id
                    button {
                        key = id
                        css {
                            padding = Padding(8.px, 14.px)
                            borderRadius = 8.px
                            border = Border(
                                1.px,
                                LineStyle.solid,
                                Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_600),
                            )
                            background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_900)
                            color = Color("#ffffff")
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { activeSection = id }
                        +title
                    }
                }
            }
        }

        initError?.let { msg ->
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                    borderRadius = 10.px
                    padding = 12.px
                    fontSize = 13.px
                    color = Color("#fecaca")
                }
                +msg
            }
        }

        if (loadingRuntime) {
            div {
                css {
                    background = Color(VerifierColors.SLATE_800)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 12.px
                    padding = 24.px
                    color = Color(VerifierColors.SLATE_300)
                    fontSize = 14.px
                }
                +"Initializing local Web Wallet storage & starter test credentials..."
            }
        } else {
            val activeRuntime = runtime
            val activeSource = presentmentSource
            if (activeRuntime != null && activeSource != null) {
                when (activeSection) {
                    "documents" -> {
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 12.px
                                padding = 18.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 14.px
                            }
                            div {
                                css {
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    flexWrap = FlexWrap.wrap
                                    gap = 10.px
                                }
                                h3 {
                                    css { margin = 0.px; fontSize = 17.px; color = Color("#ffffff") }
                                    +"Stored Test Credentials"
                                }
                                div {
                                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                                    button {
                                        css {
                                            padding = Padding(8.px, 14.px)
                                            borderRadius = 8.px
                                            border = None.none
                                            background = Color(VerifierColors.BLUE_600)
                                            color = Color("#ffffff")
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = { showAddDocModal = true }
                                        +"+ Issue Document"
                                    }
                                    button {
                                        css {
                                            padding = Padding(8.px, 12.px)
                                            borderRadius = 8.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 12.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            mainScope.launch {
                                                for (docId in activeRuntime.documentStore.listDocumentIds()) {
                                                    activeRuntime.documentStore.deleteDocument(docId)
                                                }
                                                activeRuntime.ensureStarterDocuments()
                                                reloadDocuments(activeRuntime)
                                                appendLog("Reset starter test documents (mDL + EU PID).")
                                            }
                                        }
                                        +"Reset Starter Docs"
                                    }
                                }
                            }

                            if (docCards.isEmpty()) {
                                span {
                                    css { fontSize = 13.px; color = Color(VerifierColors.SLATE_400) }
                                    +"No credentials in wallet. Click '+ Issue Document' or 'Reset Starter Docs'."
                                }
                            } else {
                                div {
                                    css {
                                        display = Display.grid
                                        gridTemplateColumns = "repeat(auto-fit, minmax(min(100%, 340px), 1fr))"
                                            .unsafeCast<web.cssom.GridTemplateColumns>()
                                        gap = 14.px
                                    }
                                    docCards.forEach { card ->
                                        val doc = card.document
                                        val expanded = doc.identifier in expandedDocIds
                                        div {
                                            key = doc.identifier
                                            css {
                                                background = Color(VerifierColors.SLATE_950)
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                borderRadius = 10.px
                                                padding = 14.px
                                                display = Display.flex
                                                flexDirection = FlexDirection.column
                                                gap = 10.px
                                            }
                                            div {
                                                css {
                                                    display = Display.flex
                                                    justifyContent = JustifyContent.spaceBetween
                                                    gap = 10.px
                                                    alignItems = AlignItems.flexStart
                                                }
                                                div {
                                                    css { display = Display.flex; gap = 10.px; alignItems = AlignItems.center }
                                                    card.portraitDataUri?.let { uri ->
                                                        img {
                                                            src = uri
                                                            alt = docDisplayName(doc)
                                                            css {
                                                                width = 44.px
                                                                height = 54.px
                                                                objectFit = "cover".unsafeCast<web.cssom.ObjectFit>()
                                                                borderRadius = 6.px
                                                                border = Border(
                                                                    1.px,
                                                                    LineStyle.solid,
                                                                    Color(VerifierColors.SLATE_600),
                                                                )
                                                            }
                                                        }
                                                    }
                                                    div {
                                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 3.px }
                                                        span {
                                                            css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color("#ffffff") }
                                                            +docDisplayName(doc)
                                                        }
                                                        span {
                                                            css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                                                            +(doc.typeDisplayName ?: "Credential")
                                                        }
                                                    }
                                                }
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
                                                        mainScope.launch {
                                                            activeRuntime.documentStore.deleteDocument(doc.identifier)
                                                            reloadDocuments(activeRuntime)
                                                            appendLog("Deleted document '${docDisplayName(doc)}'.")
                                                        }
                                                    }
                                                    +"Delete"
                                                }
                                            }

                                            div {
                                                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                                card.credentials.forEach { cred ->
                                                    span {
                                                        key = cred.identifier
                                                        css {
                                                            background = Color(VerifierColors.SLATE_900)
                                                            border = Border(
                                                                1.px,
                                                                LineStyle.solid,
                                                                Color(VerifierColors.SLATE_700),
                                                            )
                                                            color = Color(VerifierColors.SKY_400)
                                                            borderRadius = 999.px
                                                            padding = Padding(2.px, 8.px)
                                                            fontSize = 10.px
                                                            fontFamily = FontFamily.monospace
                                                        }
                                                        +credentialFormatBadge(cred)
                                                    }
                                                }
                                            }

                                            button {
                                                css {
                                                    alignSelf = web.cssom.AlignSelf.flexStart
                                                    padding = Padding(5.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SLATE_300)
                                                    fontSize = 11.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    expandedDocIds = if (expanded) {
                                                        expandedDocIds - doc.identifier
                                                    } else {
                                                        expandedDocIds + doc.identifier
                                                    }
                                                }
                                                +if (expanded) {
                                                    "Hide Claims (${card.claims.size})"
                                                } else {
                                                    "Inspect Claims (${card.claims.size})"
                                                }
                                            }

                                            if (expanded) {
                                                div {
                                                    css {
                                                        maxHeight = 220.px
                                                        overflowY = Auto.auto
                                                        display = Display.flex
                                                        flexDirection = FlexDirection.column
                                                        gap = 4.px
                                                        padding = 8.px
                                                        borderRadius = 6.px
                                                        background = Color(VerifierColors.SLATE_900)
                                                    }
                                                    card.claims.forEachIndexed { cIdx, claim ->
                                                        div {
                                                            key = "doc-${doc.identifier}-c-$cIdx"
                                                            css {
                                                                display = Display.flex
                                                                justifyContent = JustifyContent.spaceBetween
                                                                gap = 8.px
                                                                fontSize = 11.px
                                                            }
                                                            span {
                                                                css { color = Color(VerifierColors.SLATE_400) }
                                                                +claim.displayName
                                                            }
                                                            span {
                                                                css {
                                                                    color = Color(VerifierColors.SLATE_100)
                                                                    fontFamily = FontFamily.monospace
                                                                    wordBreak = WordBreak.breakAll
                                                                }
                                                                +if (extractPortraitDataUri(claim) != null) {
                                                                    "[Portrait Image]"
                                                                } else {
                                                                    safeRenderClaim(claim)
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

                    "present" -> {
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 12.px
                                padding = 18.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 14.px
                            }
                            div {
                                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center }
                                div {
                                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                                    listOf(
                                        "uri" to "URI Schemes & QR (mdoc:// / openid4vp://)",
                                        "ble" to "Proximity BLE (Web Bluetooth)",
                                    ).forEach { (id, title) ->
                                        val active = presentMode == id
                                        button {
                                            css {
                                                padding = Padding(8.px, 14.px)
                                                borderRadius = 8.px
                                                border = Border(
                                                    1.px,
                                                    LineStyle.solid,
                                                    Color(if (active) VerifierColors.EMERALD_600 else VerifierColors.SLATE_600),
                                                )
                                                background = Color(
                                                    if (active) VerifierColors.EMERALD_600 else VerifierColors.SLATE_900
                                                )
                                                color = Color("#ffffff")
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { presentMode = id }
                                            +title
                                        }
                                    }
                                }
                                button {
                                    css {
                                        padding = Padding(6.px, 10.px)
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SLATE_300)
                                        fontSize = 11.px
                                        cursor = Cursor.pointer
                                    }
                                    onClick = { showLogs = !showLogs }
                                    +if (showLogs) {
                                        "Hide Event Log (${eventLogs.size})"
                                    } else {
                                        "Inspect Event Log & HTTP Traces (${eventLogs.size} / ${httpTraces.size})"
                                    }
                                }
                            }

                            if (presentMode == "uri") {
                                WalletUriPresentmentPanel {
                                    key = "wallet-uri-panel"
                                    this.runtime = activeRuntime
                                    this.presentmentSource = activeSource
                                    this.pendingUri = pendingUri
                                    onConsumePendingUri = { pendingUri = null }
                                    onForwardReaderQrUri = { readerUri ->
                                        pendingReaderQrUri = readerUri
                                        presentMode = "ble"
                                    }
                                    onLogEvent = ::appendLog
                                    onHttpTrace = { trace ->
                                        httpTraces = (listOf(trace) + httpTraces).take(50)
                                        appendLog(
                                            "HTTP ${trace.method} ${trace.url.take(64)} -> " +
                                                "${trace.statusCode ?: "ERR"} (${if (trace.relayed) "relayed" else "direct"})"
                                        )
                                    }
                                    this.externalRelayEnabled = externalRelayEnabled
                                    onSetExternalRelayEnabled = { next ->
                                        WebWalletBridge.setExternalRelayEnabled(next)
                                        externalRelayEnabled = next
                                    }
                                }
                            } else {
                                WalletProximityBlePanel {
                                    key = "wallet-ble-panel"
                                    this.runtime = activeRuntime
                                    this.presentmentSource = activeSource
                                    this.pendingReaderQrUri = pendingReaderQrUri
                                    onConsumePendingReaderQrUri = { pendingReaderQrUri = null }
                                    onLogEvent = ::appendLog
                                }
                            }

                            if (showLogs) {
                                renderLogsAndTraces(eventLogs = eventLogs, httpTraces = httpTraces)
                            }
                        }
                    }

                    "settings" -> {
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }

                            // Active IACA card
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 12.px
                                    padding = 18.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 12.px
                                }
                                h3 {
                                    css { margin = 0.px; fontSize = 17.px; color = Color("#ffffff") }
                                    +"Issuer Authority (IACA) for New Self-Signed Credentials"
                                }

                                iacaBanner?.let { msg ->
                                    div {
                                        css {
                                            background = Color("#064e3b")
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_600))
                                            borderRadius = 8.px
                                            padding = 8.px
                                            fontSize = 12.px
                                            color = Color("#d1fae5")
                                        }
                                        +msg
                                    }
                                }
                                iacaError?.let { msg ->
                                    div {
                                        css {
                                            background = Color("#450a0a")
                                            border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                                            borderRadius = 8.px
                                            padding = 8.px
                                            fontSize = 12.px
                                            color = Color("#fecaca")
                                        }
                                        +msg
                                    }
                                }

                                iacaSummary?.let { summary ->
                                    div {
                                        css {
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 10.px
                                            padding = 12.px
                                            display = Display.flex
                                            flexDirection = FlexDirection.column
                                            gap = 4.px
                                            fontSize = 12.px
                                        }
                                        span { +"Display Name: ${summary.displayName} (${summary.mode})" }
                                        span { +"Subject: ${summary.subjectName}" }
                                        span { +"Key Algorithm: ${summary.algorithmLabel} | Chain Depth: ${summary.certChainCount}" }
                                        span { +"SKI: ${summary.skiHex}" }
                                        span { +"SHA-256: ${summary.sha256FingerprintHex}" }
                                        span {
                                            +(
                                                "Valid: ${formatEpochDay(summary.validFromEpochSeconds)} to " +
                                                    formatEpochDay(summary.validUntilEpochSeconds)
                                                )
                                        }
                                        div {
                                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; marginTop = 6.px }
                                            button {
                                                css {
                                                    padding = Padding(6.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SKY_400)
                                                    fontSize = 11.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    window.navigator.clipboard.writeText(summary.certPem)
                                                    iacaBanner = "Copied active IACA PEM certificate to clipboard."
                                                }
                                                +"Copy IACA PEM"
                                            }
                                            button {
                                                css {
                                                    padding = Padding(6.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SKY_400)
                                                    fontSize = 11.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = { downloadPemFile("multipaz-tools-iaca.pem", summary.certPem) }
                                                +"Download IACA .pem"
                                            }
                                            if (summary.mode != WalletIacaMode.BUILT_IN) {
                                                button {
                                                    css {
                                                        padding = Padding(6.px, 10.px)
                                                        borderRadius = 6.px
                                                        border = Border(
                                                            1.px,
                                                            LineStyle.solid,
                                                            Color(VerifierColors.BLUE_500),
                                                        )
                                                        background = Color(VerifierColors.BLUE_600)
                                                        color = Color("#ffffff")
                                                        fontSize = 11.px
                                                        fontWeight = FontWeight.bold
                                                        cursor = Cursor.pointer
                                                    }
                                                    onClick = {
                                                        mainScope.launch {
                                                            activeRuntime.resetToBuiltInIaca()
                                                            iacaSummary = activeRuntime.getActiveIacaSummary()
                                                            iacaError = null
                                                            iacaBanner = "Reset active issuer to Built-in P-384 Multipaz Tools IACA."
                                                        }
                                                    }
                                                    +"Reset to Built-in P-384 IACA"
                                                }
                                            }
                                        }
                                    }
                                }

                                // Generate local IACA
                                div {
                                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        value = generatedIacaName
                                        placeholder = "Custom local IACA name"
                                        css {
                                            flexGrow = number(1.0)
                                            minWidth = 200.px
                                            padding = 7.px
                                            borderRadius = 6.px
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 12.px
                                        }
                                        onChange = { e -> generatedIacaName = e.target.unsafeCast<HTMLInputElement>().value }
                                    }
                                    select {
                                        value = selectedIacaAlgorithm.name
                                        css {
                                            padding = 7.px
                                            borderRadius = 6.px
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 12.px
                                        }
                                        onChange = { e ->
                                            selectedIacaAlgorithm = Algorithm.valueOf(
                                                e.target.unsafeCast<HTMLSelectElement>().value
                                            )
                                        }
                                        iacaAlgOptions.forEach { opt ->
                                            option {
                                                key = opt.algorithm.name
                                                value = opt.algorithm.name
                                                +opt.displayName
                                            }
                                        }
                                    }
                                    button {
                                        css {
                                            padding = Padding(7.px, 12.px)
                                            borderRadius = 6.px
                                            border = None.none
                                            background = Color(VerifierColors.BLUE_600)
                                            color = Color("#ffffff")
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            mainScope.launch {
                                                try {
                                                    val created = activeRuntime.generateLocalIaca(
                                                        displayName = generatedIacaName,
                                                        algorithm = selectedIacaAlgorithm,
                                                    )
                                                    iacaSummary = created
                                                    iacaError = null
                                                    iacaBanner = "Generated and persisted new local ${created.algorithmLabel} IACA."
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Exception) {
                                                    iacaError = e.message ?: "Failed generating IACA"
                                                }
                                            }
                                        }
                                        +"Generate Local IACA"
                                    }
                                }

                                // Import PEM Cert + Private Key OR PKCS#12
                                div {
                                    css {
                                        background = Color(VerifierColors.SLATE_950)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                        borderRadius = 10.px
                                        padding = 12.px
                                        display = Display.flex
                                        flexDirection = FlexDirection.column
                                        gap = 8.px
                                    }
                                    span {
                                        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#ffffff") }
                                        +"Import Custom IACA (PEM Pair or PKCS#12 .p12/.pfx)"
                                    }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Display name (optional)"
                                        value = importDisplayName
                                        css {
                                            padding = 7.px
                                            borderRadius = 6.px
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            color = Color(VerifierColors.SLATE_100)
                                            fontSize = 12.px
                                        }
                                        onChange = { e -> importDisplayName = e.target.unsafeCast<HTMLInputElement>().value }
                                    }
                                    textarea {
                                        rows = 3
                                        placeholder = "Paste IACA X.509 certificate chain PEM (-----BEGIN CERTIFICATE-----...)"
                                        value = importCertPem
                                        css {
                                            width = 100.pct
                                            boxSizing = BoxSizing.borderBox
                                            padding = 8.px
                                            borderRadius = 6.px
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                        }
                                        onChange = { e -> importCertPem = e.target.unsafeCast<HTMLTextAreaElement>().value }
                                    }
                                    textarea {
                                        rows = 3
                                        placeholder = "Paste matching PKCS#8 private key PEM (-----BEGIN PRIVATE KEY-----...) or JWK"
                                        value = importKeyPem
                                        css {
                                            width = 100.pct
                                            boxSizing = BoxSizing.borderBox
                                            padding = 8.px
                                            borderRadius = 6.px
                                            background = Color(VerifierColors.SLATE_900)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                        }
                                        onChange = { e -> importKeyPem = e.target.unsafeCast<HTMLTextAreaElement>().value }
                                    }
                                    div {
                                        css { display = Display.flex; gap = 10.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                                        button {
                                            disabled = importCertPem.isBlank() || importKeyPem.isBlank()
                                            css {
                                                padding = Padding(7.px, 12.px)
                                                borderRadius = 6.px
                                                border = None.none
                                                background = Color(VerifierColors.EMERALD_600)
                                                color = Color("#ffffff")
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                mainScope.launch {
                                                    try {
                                                        iacaSummary = activeRuntime.importCustomIacaPem(
                                                            certChainInput = importCertPem,
                                                            privateKeyPem = importKeyPem,
                                                            displayName = importDisplayName.takeIf { it.isNotBlank() },
                                                        )
                                                        importCertPem = ""
                                                        importKeyPem = ""
                                                        iacaError = null
                                                        iacaBanner = "Imported custom PEM IACA."
                                                    } catch (e: CancellationException) {
                                                        throw e
                                                    } catch (e: Exception) {
                                                        iacaError = e.message ?: "Failed importing PEM IACA"
                                                    }
                                                }
                                            }
                                            +"Import PEM IACA"
                                        }
                                        span {
                                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                            +"or upload PKCS#12 (.p12 / .pfx):"
                                        }
                                        input {
                                            type = "file".unsafeCast<InputType>()
                                            accept = ".p12,.pfx,application/x-pkcs12"
                                            onChange = { event ->
                                                val inputEl = event.target.unsafeCast<HTMLInputElement>()
                                                val file = inputEl.files?.item(0)
                                                if (file != null) {
                                                    loadPkcs12File(
                                                        file = file,
                                                        onLoaded = { p12 ->
                                                            mainScope.launch {
                                                                try {
                                                                    iacaSummary = activeRuntime.importCustomIacaPkcs12(
                                                                        pkcs12 = p12,
                                                                        displayName = importDisplayName.takeIf {
                                                                            it.isNotBlank()
                                                                        },
                                                                    )
                                                                    iacaError = null
                                                                    iacaBanner = "Imported custom PKCS#12 IACA."
                                                                } catch (e: CancellationException) {
                                                                    throw e
                                                                } catch (e: Exception) {
                                                                    iacaError = e.message ?: "Failed importing PKCS#12"
                                                                } finally {
                                                                    try {
                                                                        p12.privateKey.close()
                                                                    } catch (_: Exception) {
                                                                    }
                                                                }
                                                            }
                                                        },
                                                        onNeedPassphrase = { rawBytes ->
                                                            pendingPkcs12Bytes = rawBytes
                                                            pkcs12Passphrase = ""
                                                            iacaError = null
                                                        },
                                                        onError = { err -> iacaError = err },
                                                    )
                                                }
                                            }
                                        }
                                    }

                                    pendingPkcs12Bytes?.let { rawBytes ->
                                        div {
                                            css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                            input {
                                                type = "password".unsafeCast<InputType>()
                                                placeholder = "PKCS#12 passphrase"
                                                value = pkcs12Passphrase
                                                css {
                                                    padding = 6.px
                                                    borderRadius = 6.px
                                                    background = Color(VerifierColors.SLATE_900)
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    color = Color(VerifierColors.SLATE_100)
                                                }
                                                onChange = { e -> pkcs12Passphrase = e.target.unsafeCast<HTMLInputElement>().value }
                                            }
                                            button {
                                                css {
                                                    padding = Padding(6.px, 12.px)
                                                    borderRadius = 6.px
                                                    border = None.none
                                                    background = Color(VerifierColors.EMERALD_600)
                                                    color = Color("#ffffff")
                                                    fontSize = 12.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    mainScope.launch {
                                                        var p12: Pkcs12? = null
                                                        try {
                                                            val decodedP12 = Pkcs12.fromDer(
                                                                ByteString(rawBytes),
                                                                passphrase = pkcs12Passphrase,
                                                            )
                                                            p12 = decodedP12
                                                            iacaSummary = activeRuntime.importCustomIacaPkcs12(
                                                                pkcs12 = decodedP12,
                                                                displayName = importDisplayName.takeIf { it.isNotBlank() },
                                                            )
                                                            pendingPkcs12Bytes = null
                                                            pkcs12Passphrase = ""
                                                            iacaError = null
                                                            iacaBanner = "Imported passphrase-protected PKCS#12 IACA."
                                                        } catch (_: Pkcs12WrongPassphraseException) {
                                                            iacaError = "Incorrect PKCS#12 passphrase."
                                                        } catch (e: CancellationException) {
                                                            throw e
                                                        } catch (e: Exception) {
                                                            iacaError = e.message ?: "Failed decrypting PKCS#12"
                                                        } finally {
                                                            try {
                                                                p12?.privateKey?.close()
                                                            } catch (_: Exception) {
                                                            }
                                                        }
                                                    }
                                                }
                                                +"Unlock & Import PKCS#12"
                                            }
                                            button {
                                                css {
                                                    padding = Padding(6.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SLATE_300)
                                                    fontSize = 12.px
                                                }
                                                onClick = { pendingPkcs12Bytes = null }
                                                +"Cancel"
                                            }
                                        }
                                    }
                                }
                            }

                            // Reader Trust Roots
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 12.px
                                    padding = 18.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }
                                div {
                                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                    h3 {
                                        css { margin = 0.px; fontSize = 17.px; color = Color("#ffffff") }
                                        +"Trusted Verifier / Reader Root CAs (${readerRoots.size})"
                                    }
                                    button {
                                        css {
                                            padding = Padding(5.px, 10.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.SLATE_300)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            mainScope.launch {
                                                try {
                                                    activeRuntime.refreshBuiltInReaderRoots()
                                                    readerRoots = activeRuntime.getReaderRootEntries()
                                                    readerTrustError = null
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Exception) {
                                                    readerTrustError = e.message ?: "Failed refreshing reader roots"
                                                }
                                            }
                                        }
                                        +"Refresh Built-in Reader Roots"
                                    }
                                }
                                readerTrustError?.let { msg ->
                                    span { css { fontSize = 12.px; color = Color(VerifierColors.RED_400) }; +msg }
                                }
                                readerRoots.forEach { entry ->
                                    div {
                                        key = "${entry.builtIn}-${entry.id}"
                                        css {
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                            borderRadius = 8.px
                                            padding = 8.px
                                            display = Display.flex
                                            justifyContent = JustifyContent.spaceBetween
                                            alignItems = AlignItems.center
                                            flexWrap = FlexWrap.wrap
                                            gap = 8.px
                                            fontSize = 12.px
                                        }
                                        div {
                                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                            span {
                                                css { fontWeight = FontWeight.bold; color = Color("#ffffff") }
                                                +"${entry.displayName} (${entry.algorithmLabel})"
                                            }
                                            span {
                                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                                +if (entry.builtIn) "Built-in Test Reader Root" else "Custom Imported Root"
                                            }
                                        }
                                        if (!entry.builtIn) {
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
                                                    mainScope.launch {
                                                        activeRuntime.removeCustomReaderRoot(entry.id)
                                                        readerRoots = activeRuntime.getReaderRootEntries()
                                                    }
                                                }
                                                +"Remove"
                                            }
                                        }
                                    }
                                }
                                input {
                                    type = "text".unsafeCast<InputType>()
                                    placeholder = "Custom reader root label (optional)"
                                    value = newReaderRootName
                                    css {
                                        padding = 7.px
                                        borderRadius = 6.px
                                        background = Color(VerifierColors.SLATE_950)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                    onChange = { e -> newReaderRootName = e.target.unsafeCast<HTMLInputElement>().value }
                                }
                                textarea {
                                    rows = 2
                                    placeholder = "Paste custom verifier/reader root CA PEM certificate..."
                                    value = newReaderRootPem
                                    css {
                                        width = 100.pct
                                        boxSizing = BoxSizing.borderBox
                                        padding = 7.px
                                        borderRadius = 6.px
                                        background = Color(VerifierColors.SLATE_950)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        color = Color(VerifierColors.SLATE_100)
                                        fontFamily = FontFamily.monospace
                                        fontSize = 11.px
                                    }
                                    onChange = { e -> newReaderRootPem = e.target.unsafeCast<HTMLTextAreaElement>().value }
                                }
                                button {
                                    disabled = newReaderRootPem.isBlank()
                                    css {
                                        alignSelf = web.cssom.AlignSelf.flexStart
                                        padding = Padding(7.px, 12.px)
                                        borderRadius = 6.px
                                        border = None.none
                                        background = Color(VerifierColors.BLUE_600)
                                        color = Color("#ffffff")
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        mainScope.launch {
                                            try {
                                                activeRuntime.addCustomReaderRoot(
                                                    certInput = newReaderRootPem,
                                                    displayName = newReaderRootName.takeIf { it.isNotBlank() },
                                                )
                                                readerRoots = activeRuntime.getReaderRootEntries()
                                                newReaderRootPem = ""
                                                newReaderRootName = ""
                                                readerTrustError = null
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Exception) {
                                                readerTrustError = e.message ?: "Failed importing reader root"
                                            }
                                        }
                                    }
                                    +"Add Custom Reader Root"
                                }
                            }

                            // Browser web+ Protocol Handler Registration + Wipe
                            div {
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 12.px
                                    padding = 18.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }
                                h3 {
                                    css { margin = 0.px; fontSize = 17.px; color = Color("#ffffff") }
                                    +"Browser Link Handlers & Local Storage Wipe"
                                }
                                p {
                                    css { margin = 0.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                                    +(
                                        "Browsers only allow websites to register schemes prefixed with 'web+' " +
                                            "(registerProtocolHandler). Standard 'mdoc://' and 'openid4vp://' links are " +
                                            "handled via QR/paste or 1-click from /verifier & /verifier-openid4vp."
                                        )
                                }
                                div {
                                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                                    WEB_PLUS_SCHEMES.forEach { (scheme, mapsTo) ->
                                        button {
                                            key = scheme
                                            css {
                                                padding = Padding(6.px, 10.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                background = Color(VerifierColors.SLATE_900)
                                                color = Color(VerifierColors.SKY_400)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                try {
                                                    val template = "${window.location.origin}/wallet?handlerUri=%s"
                                                    window.navigator.asDynamic().registerProtocolHandler(
                                                        scheme,
                                                        template,
                                                        "Multipaz Web Wallet",
                                                    )
                                                    protocolHandlerNotice =
                                                        "Requested browser registration for '$scheme:' (normalizes to $mapsTo)."
                                                } catch (e: Exception) {
                                                    protocolHandlerNotice =
                                                        "Could not register '$scheme:' in this browser: ${e.message}"
                                                }
                                            }
                                            +"Register $scheme:"
                                        }
                                    }
                                }
                                protocolHandlerNotice?.let { msg ->
                                    span { css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }; +msg }
                                }

                                // Danger Zone: Disable & Wipe Wallet
                                div {
                                    css {
                                        marginTop = 8.px
                                        padding = 12.px
                                        borderRadius = 8.px
                                        background = Color("#450a0a")
                                        border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                                        display = Display.flex
                                        flexDirection = FlexDirection.column
                                        gap = 8.px
                                    }
                                    if (!confirmWipeOpen) {
                                        button {
                                            css {
                                                alignSelf = web.cssom.AlignSelf.flexStart
                                                padding = Padding(8.px, 14.px)
                                                borderRadius = 8.px
                                                border = None.none
                                                background = Color("#dc2626")
                                                color = Color("#ffffff")
                                                fontSize = 13.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { confirmWipeOpen = true }
                                            +"Disable & Wipe Wallet"
                                        }
                                    } else {
                                        span {
                                            css { fontSize = 12.px; color = Color("#fecaca"); fontWeight = FontWeight.bold }
                                            +(
                                                "Confirm permanently erasing all credentials, keys, custom IACAs, and " +
                                                    "IndexedDB '$WALLET_DB_NAME'?"
                                                )
                                        }
                                        div {
                                            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                                            button {
                                                disabled = wiping
                                                css {
                                                    padding = Padding(7.px, 14.px)
                                                    borderRadius = 6.px
                                                    border = None.none
                                                    background = Color("#dc2626")
                                                    color = Color("#ffffff")
                                                    fontSize = 12.px
                                                    fontWeight = FontWeight.bold
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = {
                                                    wiping = true
                                                    mainScope.launch {
                                                        pendingConsentRef.current?.deferred?.complete(null)
                                                        pendingConsent = null
                                                        activeRuntime.wipeWallet()
                                                        confirmWipeOpen = false
                                                        wiping = false
                                                        walletEnabled = false
                                                    }
                                                }
                                                +if (wiping) "Wiping..." else "Yes, Erase & Disable"
                                            }
                                            button {
                                                disabled = wiping
                                                css {
                                                    padding = Padding(7.px, 12.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SLATE_100)
                                                    fontSize = 12.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = { confirmWipeOpen = false }
                                                +"Cancel"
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

        WalletAddDocumentModal {
            isOpen = showAddDocModal
            this.runtime = runtime
            onClose = { showAddDocModal = false }
            onDocumentCreated = { doc ->
                val rt = runtime
                if (rt != null) {
                    mainScope.launch {
                        reloadDocuments(rt)
                        appendLog("Issued new self-signed credential '${docDisplayName(doc)}'.")
                    }
                }
            }
        }

        WalletConsentModal {
            pendingRequest = pendingConsent
            onCloseComplete = { pendingConsent = null }
        }
    }
}

private fun react.ChildrenBuilder.renderDisabledLandingCard(onEnable: () -> Unit) {
    div {
        css {
            background = Color(VerifierColors.SLATE_800)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 14.px
            padding = 24.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 14.px
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 16.px
            }
        }
        div {
            css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap }
            h2 {
                css { margin = 0.px; fontSize = 22.px; color = Color("#ffffff") }
                +"Multipaz Web Wallet (Opt-In Developer Wallet)"
            }
            span {
                css {
                    background = Color("#1e293b")
                    color = Color(VerifierColors.AMBER_400)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                    borderRadius = 999.px
                    padding = Padding(2.px, 10.px)
                    fontSize = 11.px
                    fontWeight = FontWeight.bold
                }
                +"Disabled by Default"
            }
        }
        p {
            css { margin = 0.px; fontSize = 14.px; color = Color(VerifierColors.SLATE_300) }
            +(
                "Turn on a 100% client-side Multipaz wallet directly inside your browser to mint test ISO mdoc " +
                    "and SD-JWT VC credentials, test OpenID4VP and ISO 18013-7 Annex A URI flows, and present " +
                    "over Web Bluetooth proximity BLE."
                )
        }
        div {
            css {
                background = Color(VerifierColors.SLATE_950)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 10.px
                padding = 14.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 6.px
                fontSize = 13.px
                color = Color(VerifierColors.SLATE_300)
            }
            span { +"• Stored exclusively in your browser's IndexedDB ($WALLET_DB_NAME) — zero credentials sent to server." }
            span { +"• Pre-configured with built-in test-only P-384 'Multipaz Tools IACA' (or import/generate your own)." }
            span { +"• Connects 1-click from /verifier and /verifier-openid4vp, plus QR scan or pasted URIs." }
            span { +"• You can wipe all stored documents, keys, and databases at any time from Settings." }
        }
        div {
            css { display = Display.flex; gap = 10.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
            button {
                css {
                    padding = Padding(10.px, 20.px)
                    borderRadius = 8.px
                    border = None.none
                    background = Color(VerifierColors.EMERALD_600)
                    color = Color("#ffffff")
                    fontSize = 14.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                }
                onClick = { onEnable() }
                +"Enable Web Wallet"
            }
        }
    }
}

private fun react.ChildrenBuilder.renderLogsAndTraces(
    eventLogs: List<String>,
    httpTraces: List<WalletHttpTraceEntry>,
) {
    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 10.px
            padding = 12.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 8.px
        }
        span {
            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
            +"Recent Presentment Events"
        }
        pre {
            css {
                margin = 0.px
                maxHeight = 140.px
                overflowY = Auto.auto
                fontFamily = FontFamily.monospace
                fontSize = 11.px
                color = Color(VerifierColors.SLATE_300)
                whiteSpace = WhiteSpace.preWrap
            }
            +if (eventLogs.isEmpty()) "No events recorded yet." else eventLogs.joinToString("\n")
        }
        if (httpTraces.isNotEmpty()) {
            span {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300) }
                +"HTTP Traces (${httpTraces.size})"
            }
            httpTraces.forEachIndexed { idx, trace ->
                span {
                    key = "trace-$idx"
                    css {
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                        color = Color(
                            if (trace.errorMessage != null) VerifierColors.RED_400 else VerifierColors.SLATE_400
                        )
                        wordBreak = WordBreak.breakAll
                    }
                    val pathKind = if (trace.relayed) "relayed" else "direct"
                    val plainNote = if (trace.unencryptedDirectPost) " [UNENCRYPTED direct_post]" else ""
                    +"${trace.method} ${trace.url} [$pathKind -> ${trace.statusCode ?: "ERR"}]$plainNote"
                }
            }
        }
    }
}

private fun formatEpochDay(epochSeconds: Long): String {
    return try {
        Instant.fromEpochSeconds(epochSeconds)
            .toLocalDateTime(TimeZone.UTC)
            .date
            .toString()
    } catch (_: Exception) {
        epochSeconds.toString()
    }
}

private fun downloadPemFile(fileName: String, pemContent: String) {
    val blob = Blob(arrayOf(pemContent), BlobPropertyBag(type = "application/x-pem-file"))
    val blobUrl = URL.createObjectURL(blob)
    val anchor = document.createElement("a").unsafeCast<HTMLAnchorElement>()
    anchor.href = blobUrl
    anchor.download = fileName
    anchor.click()
    URL.revokeObjectURL(blobUrl)
}
