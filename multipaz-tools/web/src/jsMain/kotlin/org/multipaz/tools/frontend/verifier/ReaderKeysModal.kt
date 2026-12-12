@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlin.time.Clock
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.Pkcs12ExportModalComponent
import org.multipaz.tools.frontend.Pkcs12PassphraseModalComponent
import org.multipaz.tools.frontend.decodeInputToBytes
import org.multipaz.tools.frontend.loadPkcs12File
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifyPrivateKeyMatchesPublicKey
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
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
import web.cssom.Border
import web.cssom.BoxShadow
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
import web.cssom.Position
import web.cssom.Resize
import web.cssom.TextDecoration
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.InputType
import kotlin.time.Instant

external interface ReaderKeysModalProps : Props {
    var isOpen: Boolean
    var onClose: () -> Unit
    var runtime: VerifierRuntime?
    var serverRoots: List<ReaderRootSummaryDto>
    var poolStatuses: List<BuiltInPoolStatus>
    var importedKeys: List<ImportedReaderKey>
    var ephemeralKeys: List<EphemeralReaderKey>
    var onRefreshPool: (profileId: String) -> Unit
    var onClearPool: (profileId: String) -> Unit
    var onAddImportedKey: (ImportedReaderKey) -> Unit
    var onRemoveImportedKey: (id: String) -> Unit
    var onAddEphemeralKey: (EphemeralReaderKey) -> Unit
    var onToggleEphemeralAutoRotate: (id: String, enabled: Boolean) -> Unit
    var onRotateEphemeralKey: (id: String) -> Unit
    var onRemoveEphemeralKey: (id: String) -> Unit
    var onOpenX509Inspector: (pem: String) -> Unit
}

private enum class KeysModalTab {
    BUILTIN_POOLS,
    IMPORTED,
    AUTO_GENERATED,
}

val ReaderKeysModal: FC<ReaderKeysModalProps> = FC { props ->
    var activeTab by useState(KeysModalTab.BUILTIN_POOLS)
    var statusMsg by useState("")
    var errorMsg by useState("")

    // PKCS#12 passphrase prompt modal state
    var pendingP12Bytes by useState<ByteArray?>(null)
    var pendingP12Label by useState("")
    var showP12PassModal by useState(false)

    // PKCS#12 copy/paste state
    var p12PasteInput by useState("")
    var p12LabelInput by useState("")

    // PEM / JWK / COSE + Cert chain paste state
    var rawLabelInput by useState("")
    var rawCertChainInput by useState("")
    var rawPrivateKeyInput by useState("")

    // Auto-generated single-use key builder state
    var genAlgorithmName by useState(Algorithm.ESP256.name)
    var genSubjectCn by useState("Multipaz Single-Use Reader")
    var genDnsName by useState("")
    var genLabelInput by useState("")
    var genAutoRotate by useState(true)
    var isGenerating by useState(false)

    // PKCS#12 Export modal state
    var exportKeyPair by useState<Triple<org.multipaz.crypto.PrivateKey, X509CertChain, String>?>(null)

    useEffect(props.isOpen) {
        if (!props.isOpen) {
            pendingP12Bytes?.fill(0)
            pendingP12Bytes = null
            showP12PassModal = false
        }
    }

    if (!props.isOpen) return@FC

    fun formatDate(epochSec: Long): String {
        if (epochSec <= 0L) return "—"
        val ldt = Instant.fromEpochSeconds(epochSec).toLocalDateTime(TimeZone.UTC)
        return "${ldt.year}-${ldt.monthNumber.toString().padStart(2, '0')}-${ldt.dayOfMonth.toString().padStart(2, '0')}"
    }

    suspend fun validateChainForReaderAuth(chain: X509CertChain) {
        val leaf = chain.certificates.firstOrNull()
            ?: throw IllegalArgumentException("Certificate chain is empty")
        chain.validate(validateAt = Clock.System.now())
        if (chain.certificates.size == 1 && leaf.subject == leaf.issuer) {
            leaf.verify(leaf.publicKey)
        }
    }

    suspend fun handleDecodedPkcs12(p12: Pkcs12, labelOverride: String, sourceLabel: String) {
        try {
            val leaf = p12.certChain.certificates.firstOrNull()
                ?: throw IllegalArgumentException("Certificate chain is empty")
            validateChainForReaderAuth(p12.certChain)
            verifyPrivateKeyMatchesPublicKey(p12.privateKey, leaf.publicKey, requireSigning = true)
            val leafSubject = leaf.subject.commonName
            val label = labelOverride.trim().ifEmpty { leafSubject ?: "Imported PKCS#12 Key" }
            val item = ImportedReaderKey(
                id = newUiId("imp"),
                label = label,
                privateKey = p12.privateKey,
                certChain = p12.certChain,
                algorithmLabel = keyDisplayLabel(p12.privateKey.publicKey),
                sourceLabel = sourceLabel,
            )
            props.onAddImportedKey(item)
            statusMsg = "Imported reader key '$label' (${item.algorithmLabel})."
            errorMsg = ""
        } catch (e: CancellationException) {
            p12.privateKey.close()
            throw e
        } catch (e: Error) {
            p12.privateKey.close()
            throw e
        } catch (e: Throwable) {
            p12.privateKey.close()
            throw e
        }
    }

    val availableGenAlgorithms: List<Triple<Algorithm, String, Boolean>> = buildList {
        add(Triple(Algorithm.ESP256, "EC P-256 (ES256)", EcCurve.P256 in Crypto.supportedCurves))
        add(Triple(Algorithm.ESP384, "EC P-384 (ES384)", EcCurve.P384 in Crypto.supportedCurves))
        add(Triple(Algorithm.ESP512, "EC P-521 (ES512)", EcCurve.P521 in Crypto.supportedCurves))
        add(Triple(Algorithm.ED25519, "Ed25519 (EdDSA)", EcCurve.ED25519 in Crypto.supportedCurves))
        add(Triple(Algorithm.ML_DSA_44, "PQ ML-DSA-44", Algorithm.ML_DSA_44 in Crypto.supportedMlDsaAlgorithms))
        add(Triple(Algorithm.ML_DSA_65, "PQ ML-DSA-65", Algorithm.ML_DSA_65 in Crypto.supportedMlDsaAlgorithms))
        add(Triple(Algorithm.ML_DSA_87, "PQ ML-DSA-87", Algorithm.ML_DSA_87 in Crypto.supportedMlDsaAlgorithms))
        add(
            Triple(
                Algorithm.ML_DSA_65_ES384,
                "Hybrid ML-DSA-65 + ES384",
                Algorithm.ML_DSA_65_ES384 in Crypto.supportedHybridSigningAlgorithms,
            )
        )
        add(
            Triple(
                Algorithm.ML_DSA_44_ES256,
                "Hybrid ML-DSA-44 + ES256",
                Algorithm.ML_DSA_44_ES256 in Crypto.supportedHybridSigningAlgorithms,
            )
        )
        add(
            Triple(
                Algorithm.ML_DSA_87_ES384,
                "Hybrid ML-DSA-87 + ES384",
                Algorithm.ML_DSA_87_ES384 in Crypto.supportedHybridSigningAlgorithms,
            )
        )
    }

    div {
        css {
            position = Position.fixed
            top = 0.px
            left = 0.px
            right = 0.px
            bottom = 0.px
            backgroundColor = Color("rgba(2, 6, 23, 0.8)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            zIndex = integer(1050)
        }
        onClick = { props.onClose() }

        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 16.px
                padding = 24.px
                width = 920.px
                maxWidth = 95.pct
                maxHeightDvh(90)
                overflowY = "auto".unsafeCast<Overflow>()
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.65)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 14.px
                    maxWidth = 96.pct
                    borderRadius = 12.px
                }
            }
            onClick = { it.stopPropagation() }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.flexStart; gap = 8.px }
                div {
                    h3 {
                        css { fontSize = 18.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"Reader Authentication Keys & Server CAs"
                    }
                    p {
                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400); marginTop = 4.px }
                        +"Manage built-in server-certified key pools, import custom PKCS#12 or PEM/JWK keys, or generate ephemeral single-use reader keys."
                    }
                }
                button {
                    css {
                        flexShrink = number(0.0)
                        minWidth = 32.px
                        minHeight = 32.px
                        background = Color("transparent")
                        border = None.none
                        color = Color(VerifierColors.SLATE_400)
                        fontSize = 18.px
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"✕"
                }
            }

            // Tab Switcher
            div {
                css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                listOf(
                    KeysModalTab.BUILTIN_POOLS to "Built-in Certified Pools (${props.poolStatuses.size})",
                    KeysModalTab.IMPORTED to "Import Keys (${props.importedKeys.size})",
                    KeysModalTab.AUTO_GENERATED to "Auto-Generated Single-Use (${props.ephemeralKeys.size})",
                ).forEach { (tab, labelText) ->
                    val active = activeTab == tab
                    button {
                        css {
                            padding = Padding(8.px, 14.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700))
                            background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                            color = Color("#ffffff")
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { activeTab = tab; errorMsg = ""; statusMsg = "" }
                        +labelText
                    }
                }
            }

            if (statusMsg.isNotEmpty()) {
                div {
                    css {
                        background = Color("#064e3b")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.EMERALD_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        color = Color("#d1fae5")
                    }
                    +statusMsg
                }
            }
            if (errorMsg.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        color = Color("#fecaca")
                    }
                    +errorMsg
                }
            }

            when (activeTab) {
                KeysModalTab.BUILTIN_POOLS -> {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 12.px }
                        props.poolStatuses.forEach { pool ->
                            val rootSummary = props.serverRoots.find { it.id == pool.profileId }
                            div {
                                key = pool.profileId
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 12.px
                                    padding = 14.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 8.px
                                }
                                div {
                                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                    div {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                                        span {
                                            css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                            +pool.displayName
                                        }
                                        span {
                                            css {
                                                background = Color("#78350f")
                                                color = Color("#fde68a")
                                                padding = Padding(2.px, 8.px)
                                                borderRadius = 6.px
                                                fontSize = 10.px
                                                fontWeight = FontWeight.bold
                                            }
                                            +"Test-Only Reader Root CA"
                                        }
                                        span {
                                            css {
                                                background = Color(if (pool.browserSupported) "#064e3b" else "#78350f")
                                                color = Color(if (pool.browserSupported) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                                                padding = Padding(2.px, 8.px)
                                                borderRadius = 6.px
                                                fontSize = 11.px
                                                fontWeight = FontWeight.bold
                                            }
                                            +if (pool.browserSupported) "Cached Keys: ${pool.cachedKeyCount}/6" else "Browser WebCrypto Unsupported"
                                        }
                                    }

                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                        button {
                                            css {
                                                padding = Padding(5.px, 10.px)
                                                borderRadius = 6.px
                                                border = None.none
                                                background = Color(VerifierColors.BLUE_600)
                                                color = Color("#ffffff")
                                                fontSize = 11.px
                                                fontWeight = FontWeight.bold
                                                cursor = if (pool.browserSupported) Cursor.pointer else Cursor.notAllowed
                                            }
                                            disabled = !pool.browserSupported
                                            onClick = { props.onRefreshPool(pool.profileId) }
                                            +"Replenish Pool"
                                        }
                                        button {
                                            css {
                                                padding = Padding(5.px, 10.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                background = Color(VerifierColors.SLATE_900)
                                                color = Color(VerifierColors.SLATE_300)
                                                fontSize = 11.px
                                                cursor = if (pool.browserSupported) Cursor.pointer else Cursor.notAllowed
                                            }
                                            disabled = !pool.browserSupported
                                            onClick = { props.onClearPool(pool.profileId) }
                                            +"Clear Cache"
                                        }
                                        if (rootSummary != null) {
                                            if (isSafeReaderRootUrl(rootSummary.pemUrl)) {
                                                a {
                                                    href = rootSummary.pemUrl
                                                    download = "multipaz-reader-root-${rootSummary.id}.pem"
                                                    css {
                                                        padding = Padding(5.px, 10.px)
                                                        borderRadius = 6.px
                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                        background = Color(VerifierColors.SLATE_900)
                                                        color = Color(VerifierColors.SKY_400)
                                                        fontSize = 11.px
                                                        textDecoration = None.none
                                                    }
                                                    +"Root .pem"
                                                }
                                            }
                                            if (isSafeReaderRootUrl(rootSummary.derUrl)) {
                                                a {
                                                    href = rootSummary.derUrl
                                                    download = "multipaz-reader-root-${rootSummary.id}.der"
                                                    css {
                                                        padding = Padding(5.px, 10.px)
                                                        borderRadius = 6.px
                                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                        background = Color(VerifierColors.SLATE_900)
                                                        color = Color(VerifierColors.SKY_400)
                                                        fontSize = 11.px
                                                        textDecoration = None.none
                                                    }
                                                    +"Root .der"
                                                }
                                            }
                                            button {
                                                css {
                                                    padding = Padding(5.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SKY_400)
                                                    fontSize = 11.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = { props.onOpenX509Inspector(rootSummary.certPem) }
                                                +"Inspect Root /x509"
                                            }
                                        }
                                    }
                                }

                                if (rootSummary != null) {
                                    div {
                                        css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); fontFamily = FontFamily.monospace; wordBreak = WordBreak.breakAll }
                                        +"Root Subject: ${rootSummary.subject} • Valid: ${formatDate(rootSummary.notBeforeEpochSeconds)} → ${formatDate(rootSummary.notAfterEpochSeconds)}"
                                    }
                                    div {
                                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400); fontFamily = FontFamily.monospace; wordBreak = WordBreak.breakAll }
                                        +"SHA-256: ${rootSummary.sha256Fingerprint}"
                                    }
                                }
                                if (!pool.lastError.isNullOrBlank()) {
                                    div {
                                        css { fontSize = 11.px; color = Color(VerifierColors.RED_400); wordBreak = WordBreak.breakAll }
                                        +"Last error: ${pool.lastError}"
                                    }
                                }
                            }
                        }
                    }
                }

                KeysModalTab.IMPORTED -> {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }

                        // A. PKCS#12 File Upload & Copy-Paste
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 12.px
                                padding = 14.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 10.px
                            }
                            h4 {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                                +"Option A: PKCS#12 Container (.p12 / .pfx) via File or Base64/Hex Paste"
                            }
                            div {
                                css { display = Display.flex; gap = 10.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                                input {
                                    type = "text".unsafeCast<InputType>()
                                    placeholder = "Optional key label"
                                    value = p12LabelInput
                                    onChange = { p12LabelInput = it.target.value }
                                    css {
                                        flexGrow = web.cssom.number(1.0)
                                        minWidth = 200.px
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        padding = Padding(7.px, 10.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                }
                                label {
                                    css {
                                        padding = Padding(7.px, 12.px)
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SKY_400)
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    +"Upload .p12 / .pfx"
                                    input {
                                        type = "file".unsafeCast<InputType>()
                                        accept = ".p12,.pfx"
                                        css { display = None.none }
                                        onChange = { ev ->
                                            val file = ev.target.files?.item(0)
                                            if (file != null) {
                                                loadPkcs12File(
                                                    file = file,
                                                    onLoaded = { p12 ->
                                                        mainScope.launch {
                                                            try {
                                                                handleDecodedPkcs12(p12, p12LabelInput, "PKCS#12 File (${file.name})")
                                                            } catch (e: CancellationException) {
                                                                throw e
                                                            } catch (e: Error) {
                                                                throw e
                                                            } catch (e: Throwable) {
                                                                errorMsg = "PKCS#12 verification failed: ${e.message ?: e}"
                                                            }
                                                        }
                                                    },
                                                    onNeedPassphrase = { raw ->
                                                        pendingP12Bytes?.fill(0)
                                                        pendingP12Bytes = raw
                                                        pendingP12Label = p12LabelInput
                                                        showP12PassModal = true
                                                    },
                                                    onError = { msg -> errorMsg = msg },
                                                )
                                            }
                                            ev.target.value = ""
                                        }
                                    }
                                }
                            }
                            textarea {
                                placeholder = "Or paste Base64, Base64Url, or Hex encoded PKCS#12 bytes here..."
                                value = p12PasteInput
                                onChange = { p12PasteInput = it.target.value }
                                rows = 2
                                css {
                                    width = 100.pct
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 8.px
                                    padding = 8.px
                                    color = Color(VerifierColors.SLATE_100)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                    resize = Resize.vertical
                                }
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                                button {
                                    css {
                                        padding = Padding(6.px, 14.px)
                                        borderRadius = 8.px
                                        border = None.none
                                        background = Color(VerifierColors.EMERALD_600)
                                        color = Color("#ffffff")
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    disabled = p12PasteInput.isBlank()
                                    onClick = {
                                        mainScope.launch {
                                            try {
                                                val raw = decodeInputToBytes(p12PasteInput.trim())
                                                try {
                                                    val p12 = Pkcs12.fromDer(ByteString(raw), passphrase = null)
                                                    handleDecodedPkcs12(p12, p12LabelInput, "PKCS#12 Pasted")
                                                    raw.fill(0)
                                                    p12PasteInput = ""
                                                } catch (_: org.multipaz.crypto.Pkcs12WrongPassphraseException) {
                                                    pendingP12Bytes?.fill(0)
                                                    pendingP12Bytes = raw
                                                    pendingP12Label = p12LabelInput
                                                    showP12PassModal = true
                                                } catch (e: CancellationException) {
                                                    raw.fill(0)
                                                    throw e
                                                } catch (e: Error) {
                                                    raw.fill(0)
                                                    throw e
                                                } catch (e: Throwable) {
                                                    raw.fill(0)
                                                    throw e
                                                }
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Error) {
                                                throw e
                                            } catch (e: Throwable) {
                                                errorMsg = "Failed to decode pasted PKCS#12: ${e.message ?: e.toString()}"
                                            }
                                        }
                                    }
                                    +"Decode & Import Pasted PKCS#12"
                                }
                            }
                        }

                        // B. PEM / JWK / COSE Key + Cert Chain Paste
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 12.px
                                padding = 14.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 10.px
                            }
                            h4 {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                                +"Option B: Paste PEM / JWK / COSE Private Key + X.509 Certificate Chain"
                            }
                            input {
                                type = "text".unsafeCast<InputType>()
                                placeholder = "Optional key label (defaults to leaf CN)"
                                value = rawLabelInput
                                onChange = { rawLabelInput = it.target.value }
                                css {
                                    width = 100.pct
                                    background = Color(VerifierColors.SLATE_900)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    borderRadius = 6.px
                                    padding = Padding(7.px, 10.px)
                                    color = Color(VerifierColors.SLATE_100)
                                    fontSize = 12.px
                                }
                            }
                            textarea {
                                placeholder = "Certificate chain (PEM -----BEGIN CERTIFICATE----- blocks, or Base64/Hex DER)..."
                                value = rawCertChainInput
                                onChange = { rawCertChainInput = it.target.value }
                                rows = 3
                                css {
                                    width = 100.pct
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 8.px
                                    padding = 8.px
                                    color = Color(VerifierColors.SLATE_100)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                    resize = Resize.vertical
                                }
                            }
                            textarea {
                                placeholder = "Private Key (PKCS#8 PEM, SEC1 EC PEM, JWK JSON, or COSE Key CDN/Hex)..."
                                value = rawPrivateKeyInput
                                onChange = { rawPrivateKeyInput = it.target.value }
                                rows = 3
                                css {
                                    width = 100.pct
                                    background = Color(VerifierColors.SLATE_950)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 8.px
                                    padding = 8.px
                                    color = Color(VerifierColors.SLATE_100)
                                    fontFamily = FontFamily.monospace
                                    fontSize = 11.px
                                    resize = Resize.vertical
                                }
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                                button {
                                    css {
                                        padding = Padding(6.px, 14.px)
                                        borderRadius = 8.px
                                        border = None.none
                                        background = Color(VerifierColors.BLUE_600)
                                        color = Color("#ffffff")
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    disabled = rawCertChainInput.isBlank() || rawPrivateKeyInput.isBlank()
                                    onClick = {
                                        mainScope.launch {
                                            var privKey: org.multipaz.crypto.PrivateKey? = null
                                            var imported = false
                                            try {
                                                val chain = parseX509CertChainFromInput(rawCertChainInput)
                                                val leafPub = chain.certificates.firstOrNull()?.publicKey
                                                    ?: throw IllegalArgumentException("Certificate chain is empty")
                                                validateChainForReaderAuth(chain)
                                                privKey = parsePrivateKeyFromInput(rawPrivateKeyInput, leafPub)
                                                verifyPrivateKeyMatchesPublicKey(privKey, leafPub, requireSigning = true)
                                                val label = rawLabelInput.trim().ifEmpty {
                                                    chain.certificates.first().subject.commonName ?: "PEM/JWK Key"
                                                }
                                                val item = ImportedReaderKey(
                                                    id = newUiId("imp"),
                                                    label = label,
                                                    privateKey = privKey,
                                                    certChain = chain,
                                                    algorithmLabel = keyDisplayLabel(leafPub),
                                                    sourceLabel = "PEM / JWK Paste",
                                                )
                                                props.onAddImportedKey(item)
                                                imported = true
                                                rawLabelInput = ""
                                                rawCertChainInput = ""
                                                rawPrivateKeyInput = ""
                                                statusMsg = "Imported key '$label' (${item.algorithmLabel})."
                                                errorMsg = ""
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Error) {
                                                throw e
                                            } catch (e: Throwable) {
                                                errorMsg = "Import failed: ${e.message ?: e.toString()}"
                                            } finally {
                                                if (!imported) {
                                                    privKey?.close()
                                                }
                                            }
                                        }
                                    }
                                    +"Import Key & Cert Chain"
                                }
                            }
                        }

                        // List of imported keys
                        if (props.importedKeys.isNotEmpty()) {
                            h4 {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                +"Active Imported Keys (${props.importedKeys.size})"
                            }
                            props.importedKeys.forEach { k ->
                                val leaf = k.certChain.certificates.firstOrNull()
                                div {
                                    key = k.id
                                    css {
                                        background = Color(VerifierColors.SLATE_800)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        borderRadius = 10.px
                                        padding = 12.px
                                        display = Display.flex
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        flexWrap = FlexWrap.wrap
                                        gap = 8.px
                                    }
                                    div {
                                        div {
                                            css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                            +"${k.label} — ${k.algorithmLabel}"
                                        }
                                        div {
                                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                            +"${k.sourceLabel} • Subject: ${leaf?.subject?.name ?: "—"} • Chain length: ${k.certChain.certificates.size}"
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; gap = 6.px }
                                        button {
                                            css {
                                                padding = Padding(4.px, 10.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                background = Color(VerifierColors.SLATE_900)
                                                color = Color(VerifierColors.EMERALD_400)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                exportKeyPair = Triple(
                                                    k.privateKey,
                                                    k.certChain,
                                                    "${k.label.lowercase().replace(Regex("[^a-z0-9]+"), "-")}.p12",
                                                )
                                            }
                                            +"Export .p12"
                                        }
                                        if (leaf != null) {
                                            button {
                                                css {
                                                    padding = Padding(4.px, 10.px)
                                                    borderRadius = 6.px
                                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                    background = Color(VerifierColors.SLATE_900)
                                                    color = Color(VerifierColors.SKY_400)
                                                    fontSize = 11.px
                                                    cursor = Cursor.pointer
                                                }
                                                onClick = { props.onOpenX509Inspector(leaf.toPem()) }
                                                +"Inspect /x509"
                                            }
                                        }
                                        button {
                                            css {
                                                padding = Padding(4.px, 10.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                background = Color(VerifierColors.SLATE_900)
                                                color = Color(VerifierColors.RED_400)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { props.onRemoveImportedKey(k.id) }
                                            +"Remove"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                KeysModalTab.AUTO_GENERATED -> {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 12.px }

                        div {
                            css {
                                background = Color(VerifierColors.SLATE_800)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 12.px
                                padding = 14.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 10.px
                            }
                            h4 {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.EMERALD_400) }
                                +"Generate Self-Signed Ephemeral Reader Key"
                            }
                            div {
                                css { display = Display.flex; gap = 10.px; flexWrap = FlexWrap.wrap }
                                select {
                                    value = genAlgorithmName
                                    onChange = { genAlgorithmName = it.target.value }
                                    css {
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        padding = Padding(7.px, 10.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                    availableGenAlgorithms.forEach { (alg, titleText, supported) ->
                                        option {
                                            value = alg.name
                                            disabled = !supported
                                            +if (supported) titleText else "$titleText (Unsupported in browser)"
                                        }
                                    }
                                }
                                input {
                                    type = "text".unsafeCast<InputType>()
                                    placeholder = "Subject CN"
                                    value = genSubjectCn
                                    onChange = { genSubjectCn = it.target.value }
                                    css {
                                        flexGrow = web.cssom.number(1.0)
                                        minWidth = 180.px
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        padding = Padding(7.px, 10.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                }
                                input {
                                    type = "text".unsafeCast<InputType>()
                                    placeholder = "Optional dNSName SAN (for OpenID4VP x509_san_dns)"
                                    value = genDnsName
                                    onChange = { genDnsName = it.target.value }
                                    css {
                                        flexGrow = web.cssom.number(1.0)
                                        minWidth = 200.px
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        padding = Padding(7.px, 10.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                }
                                input {
                                    type = "text".unsafeCast<InputType>()
                                    placeholder = "Optional label"
                                    value = genLabelInput
                                    onChange = { genLabelInput = it.target.value }
                                    css {
                                        width = 160.px
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        borderRadius = 6.px
                                        padding = Padding(7.px, 10.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 12.px
                                    }
                                }
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                label {
                                    css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                                    input {
                                        type = "checkbox".unsafeCast<InputType>()
                                        checked = genAutoRotate
                                        onChange = { genAutoRotate = it.target.checked }
                                    }
                                    +"Auto-Rotate after each live request (single-use privacy)"
                                }
                                button {
                                    css {
                                        padding = Padding(7.px, 14.px)
                                        borderRadius = 8.px
                                        border = None.none
                                        background = Color(VerifierColors.EMERALD_600)
                                        color = Color("#ffffff")
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    disabled = isGenerating
                                    onClick = {
                                        val alg = availableGenAlgorithms.find { it.first.name == genAlgorithmName }?.first
                                            ?: Algorithm.ESP256
                                        isGenerating = true
                                        mainScope.launch {
                                            try {
                                                val label = genLabelInput.trim().ifEmpty { "Single-Use ${alg.name}" }
                                                val created = generateSelfSignedReaderKey(
                                                    id = newUiId("auto"),
                                                    label = label,
                                                    algorithm = alg,
                                                    subjectCn = genSubjectCn,
                                                    autoRotate = genAutoRotate,
                                                    dnsName = genDnsName.trim().ifEmpty { null },
                                                )
                                                props.onAddEphemeralKey(created)
                                                genLabelInput = ""
                                                statusMsg = "Generated self-signed ${alg.name} reader key '${created.label}'."
                                                errorMsg = ""
                                            } catch (e: Throwable) {
                                                errorMsg = "Key generation failed: ${e.message ?: e.toString()}"
                                            } finally {
                                                isGenerating = false
                                            }
                                        }
                                    }
                                    +if (isGenerating) "Generating..." else "Generate Self-Signed Reader Key"
                                }
                            }
                        }

                        props.ephemeralKeys.forEach { ek ->
                            val leaf = ek.certChain.certificates.firstOrNull()
                            div {
                                key = ek.id
                                css {
                                    background = Color(VerifierColors.SLATE_800)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 10.px
                                    padding = 12.px
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    flexWrap = FlexWrap.wrap
                                    gap = 8.px
                                }
                                div {
                                    div {
                                        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                        +"${ek.label} — ${ek.algorithm.name}"
                                    }
                                    div {
                                        css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                        +"Subject: ${leaf?.subject?.name ?: "—"}"
                                    }
                                }
                                div {
                                    css { display = Display.flex; gap = 8.px; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap }
                                    label {
                                        css { display = Display.flex; alignItems = AlignItems.center; gap = 4.px; fontSize = 11.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                                        input {
                                            type = "checkbox".unsafeCast<InputType>()
                                            checked = ek.autoRotate
                                            onChange = { props.onToggleEphemeralAutoRotate(ek.id, it.target.checked) }
                                        }
                                        +"Auto-Rotate"
                                    }
                                    button {
                                        css {
                                            padding = Padding(4.px, 9.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.AMBER_400)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = { props.onRotateEphemeralKey(ek.id) }
                                        +"Rotate Now"
                                    }
                                    button {
                                        css {
                                            padding = Padding(4.px, 9.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.EMERALD_400)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            exportKeyPair = Triple(
                                                ek.privateKey,
                                                ek.certChain,
                                                "${ek.id}.p12",
                                            )
                                        }
                                        +"Export .p12"
                                    }
                                    if (leaf != null) {
                                        button {
                                            css {
                                                padding = Padding(4.px, 9.px)
                                                borderRadius = 6.px
                                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                                background = Color(VerifierColors.SLATE_900)
                                                color = Color(VerifierColors.SKY_400)
                                                fontSize = 11.px
                                                cursor = Cursor.pointer
                                            }
                                            onClick = { props.onOpenX509Inspector(leaf.toPem()) }
                                            +"Inspect /x509"
                                        }
                                    }
                                    button {
                                        css {
                                            padding = Padding(4.px, 9.px)
                                            borderRadius = 6.px
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                            background = Color(VerifierColors.SLATE_900)
                                            color = Color(VerifierColors.RED_400)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = { props.onRemoveEphemeralKey(ek.id) }
                                        +"Remove"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Pkcs12PassphraseModalComponent {
        isOpen = showP12PassModal
        onClose = {
            showP12PassModal = false
            pendingP12Bytes?.fill(0)
            pendingP12Bytes = null
        }
        rawBytes = pendingP12Bytes
        onDecoded = { p12 ->
            val capturedLabel = pendingP12Label
            mainScope.launch {
                try {
                    handleDecodedPkcs12(p12, capturedLabel, "PKCS#12 Protected")
                    p12PasteInput = ""
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (e: Throwable) {
                    errorMsg = "PKCS#12 verification failed: ${e.message ?: e}"
                } finally {
                    pendingP12Bytes?.fill(0)
                    pendingP12Bytes = null
                }
            }
        }
    }

    val exp = exportKeyPair
    Pkcs12ExportModalComponent {
        isOpen = exp != null
        onClose = { exportKeyPair = null }
        privateKey = exp?.first
        certChain = exp?.second
        defaultFileName = exp?.third ?: "reader-key.p12"
    }
}
