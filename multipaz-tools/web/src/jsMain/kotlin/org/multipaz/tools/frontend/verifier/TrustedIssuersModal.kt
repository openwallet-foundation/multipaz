@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlin.time.Clock
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.trustmanagement.TrustEntry
import org.multipaz.trustmanagement.TrustEntryAlreadyExistsException
import org.multipaz.trustmanagement.TrustEntryRical
import org.multipaz.trustmanagement.TrustEntryVical
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.toHex
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.h4
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.p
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
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.file.File
import web.file.FileReader
import web.html.InputType
import kotlin.time.Instant

external interface TrustedIssuersModalProps : Props {
    var isOpen: Boolean
    var onClose: () -> Unit
    var runtime: VerifierRuntime?
    var builtInEntries: List<TrustEntry>
    var builtInEnabled: Boolean
    var onToggleBuiltInEnabled: (Boolean) -> Unit
    var entries: List<TrustEntry>
    var onEntriesChanged: () -> Unit
    var onOpenX509Inspector: (pem: String) -> Unit
}

private enum class IssuerImportTab {
    X509_CERT,
    VICAL,
}

private data class DecodedVicalPreview(
    val provider: String,
    val version: String,
    val date: Instant,
    val nextUpdate: Instant?,
    val certs: List<org.multipaz.mdoc.vical.VicalCertificateInfo>,
    val error: String?,
)

private class PendingVicalImport(
    val rawBytes: ByteArray,
    val effectiveName: String,
    val isTestOnly: Boolean,
    val provider: String,
    val version: String,
    val date: Instant,
    val nextUpdate: Instant?,
    val notAfter: Instant?,
    val certCount: Int,
    val signerSubject: String,
    val signerIssuer: String,
    val signerFingerprintSha256: String,
    val signerNotBefore: Instant?,
    val signerNotAfter: Instant?,
    val warnings: List<String>,
)

private const val MAX_ISSUER_FILE_BYTES = 10L * 1024 * 1024

val TrustedIssuersModal: FC<TrustedIssuersModalProps> = FC { props ->
    var importTab by useState(IssuerImportTab.X509_CERT)
    var certPasteText by useState("")
    var certDisplayName by useState("")
    var certTestOnly by useState(false)

    var vicalPasteText by useState("")
    var vicalDisplayName by useState("")
    var vicalTestOnly by useState(false)

    var statusMsg by useState("")
    var errorMsg by useState("")
    var editingId by useState<String?>(null)
    var editingName by useState("")
    var expandedVicals by useState<Set<String>>(emptySet())
    var decodedVicals by useState<Map<String, DecodedVicalPreview>>(emptyMap())
    var pendingVicalImport by useState<PendingVicalImport?>(null)

    useEffect(props.isOpen) {
        if (!props.isOpen) {
            pendingVicalImport?.rawBytes?.fill(0)
            pendingVicalImport = null
        }
    }

    if (!props.isOpen) return@FC

    fun formatInstantShort(instant: Instant?): String {
        if (instant == null) return "—"
        val ldt = instant.toLocalDateTime(TimeZone.UTC)
        return "${ldt.year}-${ldt.monthNumber.toString().padStart(2, '0')}-${ldt.dayOfMonth.toString().padStart(2, '0')}"
    }

    suspend fun validateStandaloneCaCert(cert: X509Cert, idx: Int, now: Instant) {
        X509CertChain(listOf(cert)).validate(validateAt = now)
        require(cert.basicConstraints?.first == true) {
            "Certificate #${idx + 1} (${cert.subject.name}) is not a CA certificate (BasicConstraints cA != true)"
        }
        require(X509KeyUsage.KEY_CERT_SIGN in cert.keyUsage) {
            "Certificate #${idx + 1} (${cert.subject.name}) lacks KEY_CERT_SIGN key usage"
        }
        if (cert.subject == cert.issuer) {
            cert.verify(cert.publicKey)
        }
    }

    fun importCertText(rawText: String, overrideName: String, isTestOnly: Boolean) {
        val rt = props.runtime ?: return
        errorMsg = ""
        statusMsg = ""
        mainScope.launch {
            try {
                val now = Clock.System.now()
                val chain = parseX509CertChainFromInput(rawText)
                chain.certificates.forEachIndexed { idx, cert ->
                    validateStandaloneCaCert(cert, idx, now)
                }
                var added = 0
                var skipped = 0
                chain.certificates.forEachIndexed { idx, cert ->
                    val name = when {
                        overrideName.isNotBlank() && chain.certificates.size == 1 -> overrideName.trim()
                        overrideName.isNotBlank() -> "${overrideName.trim()} #${idx + 1}"
                        else -> cert.subject.commonName ?: cert.subject.name
                    }
                    try {
                        rt.userTrustManager.addX509Cert(
                            certificate = cert,
                            metadata = TrustMetadata(displayName = name, testOnly = isTestOnly),
                        )
                        added++
                    } catch (_: TrustEntryAlreadyExistsException) {
                        skipped++
                    }
                }
                certPasteText = ""
                certDisplayName = ""
                statusMsg = buildString {
                    append("Imported $added validated CA certificate(s).")
                    if (skipped > 0) append(" Skipped $skipped already-present SKI(s).")
                }
                props.onEntriesChanged()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                errorMsg = "Failed to import X.509 CA certificate: ${e.message ?: e.toString()}"
            }
        }
    }

    fun importVicalBytes(rawBytes: ByteArray, overrideName: String, isTestOnly: Boolean) {
        if (props.runtime == null) return
        errorMsg = ""
        statusMsg = ""
        pendingVicalImport = null
        mainScope.launch {
            try {
                val now = Clock.System.now()
                val parsed = SignedVical.parse(
                    encodedSignedVical = rawBytes,
                    disableSignatureVerification = false,
                )
                val effectiveName = overrideName.trim().ifEmpty { parsed.vical.vicalProvider }
                val signerCert = parsed.vicalProviderCertificateChain.certificates.firstOrNull()
                val fingerprint = if (signerCert != null) {
                    Crypto.digest(Algorithm.SHA256, signerCert.encoded.toByteArray())
                        .toHex().uppercase().chunked(2).joinToString(":")
                } else {
                    "—"
                }
                val blockingErrors = mutableListOf<String>()
                val warnings = mutableListOf<String>()
                if (signerCert == null) {
                    blockingErrors += "VICAL contains no provider certificate in x5chain."
                } else {
                    if (now < signerCert.validityNotBefore) {
                        blockingErrors += "VICAL signer certificate is not yet valid (${formatInstantShort(signerCert.validityNotBefore)})."
                    }
                    if (now > signerCert.validityNotAfter) {
                        blockingErrors += "VICAL signer certificate is expired (notAfter ${formatInstantShort(signerCert.validityNotAfter)})."
                    }
                }
                if (now < parsed.vical.date) {
                    blockingErrors += "VICAL issue date is in the future (${formatInstantShort(parsed.vical.date)})."
                }
                val vicalNotAfter = parsed.vical.notAfter
                if (vicalNotAfter != null) {
                    if (now > vicalNotAfter) {
                        blockingErrors += "VICAL has expired (notAfter ${formatInstantShort(vicalNotAfter)})."
                    }
                } else {
                    warnings += "VICAL does not specify a notAfter expiration timestamp."
                }
                val vicalNextUpdate = parsed.vical.nextUpdate
                if (vicalNextUpdate != null && now > vicalNextUpdate) {
                    warnings += "VICAL nextUpdate (${formatInstantShort(vicalNextUpdate)}) has passed; a newer list may be available."
                }
                try {
                    parsed.vicalProviderCertificateChain.validate(validateAt = now)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (e: Throwable) {
                    blockingErrors += "VICAL provider chain validation failed: ${e.message ?: e}."
                }
                if (blockingErrors.isNotEmpty()) {
                    rawBytes.fill(0)
                    errorMsg = "Rejected VICAL: ${blockingErrors.joinToString(" ")}"
                    return@launch
                }

                pendingVicalImport = PendingVicalImport(
                    rawBytes = rawBytes,
                    effectiveName = effectiveName,
                    isTestOnly = isTestOnly,
                    provider = parsed.vical.vicalProvider,
                    version = parsed.vical.version,
                    date = parsed.vical.date,
                    nextUpdate = parsed.vical.nextUpdate,
                    notAfter = vicalNotAfter,
                    certCount = parsed.vical.certificateInfos.size,
                    signerSubject = signerCert?.subject?.name ?: "—",
                    signerIssuer = signerCert?.issuer?.name ?: "—",
                    signerFingerprintSha256 = fingerprint,
                    signerNotBefore = signerCert?.validityNotBefore,
                    signerNotAfter = signerCert?.validityNotAfter,
                    warnings = warnings,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                errorMsg = "Failed to verify signed VICAL: ${e.message ?: e.toString()}"
            }
        }
    }

    fun readFileBytes(file: File, onBytes: (ByteArray) -> Unit) {
        val fileSize = file.size.toDouble()
        if (fileSize > MAX_ISSUER_FILE_BYTES) {
            errorMsg = "Selected file is too large (max 10 MiB)."
            return
        }
        val reader = FileReader()
        reader.asDynamic().onerror = {
            errorMsg = "Could not read file '${file.name}'."
        }
        reader.asDynamic().onload = {
            try {
                val buf = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                onBytes(Int8Array(buf).toByteArray())
            } catch (e: Throwable) {
                errorMsg = "Could not read file: ${e.message}"
            }
        }
        reader.readAsArrayBuffer(file)
    }

    fun ensureVicalDecoded(entry: TrustEntryVical) {
        if (decodedVicals.containsKey(entry.identifier)) return
        mainScope.launch {
            val preview = try {
                val parsed = SignedVical.parse(
                    encodedSignedVical = entry.encodedSignedVical.toByteArray(),
                    disableSignatureVerification = false,
                )
                DecodedVicalPreview(
                    provider = parsed.vical.vicalProvider,
                    version = parsed.vical.version,
                    date = parsed.vical.date,
                    nextUpdate = parsed.vical.nextUpdate,
                    certs = parsed.vical.certificateInfos,
                    error = null,
                )
            } catch (e: Throwable) {
                DecodedVicalPreview(
                    provider = "VICAL",
                    version = "?",
                    date = Instant.fromEpochSeconds(0),
                    nextUpdate = null,
                    certs = emptyList(),
                    error = e.message ?: e.toString(),
                )
            }
            decodedVicals = decodedVicals + (entry.identifier to preview)
        }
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
                width = 860.px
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
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.flexStart
                    gap = 8.px
                }
                div {
                    h3 {
                        css { fontSize = 18.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"Trusted Issuers (Client-Side VICAL & X.509)"
                    }
                    p {
                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400); marginTop = 4.px }
                        +"Stored locally in browser IndexedDB via TrustManager. Used to verify IACA trust chains on returned mdocs, SD-JWT VCs, and ZK documents."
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

            // Import Tabs
            div {
                css {
                    background = Color(VerifierColors.SLATE_800)
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                    borderRadius = 12.px
                    padding = 16.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 12.px
                }
                div {
                    css { display = Display.flex; gap = 8.px }
                    listOf(
                        IssuerImportTab.X509_CERT to "Import X.509 IACA Certificate",
                        IssuerImportTab.VICAL to "Import Signed VICAL (COSE_Sign1)",
                    ).forEach { (tab, labelText) ->
                        val active = importTab == tab
                        button {
                            css {
                                padding = Padding(7.px, 14.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_600))
                                background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_900)
                                color = Color("#ffffff")
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { importTab = tab }
                            +labelText
                        }
                    }
                }

                if (importTab == IssuerImportTab.X509_CERT) {
                    div {
                        css { display = Display.flex; gap = 12.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                        input {
                            type = "text".unsafeCast<InputType>()
                            placeholder = "Optional display name (defaults to Certificate CN)"
                            value = certDisplayName
                            onChange = { certDisplayName = it.target.value }
                            css {
                                flexGrow = web.cssom.number(1.0)
                                minWidth = 220.px
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                padding = Padding(7.px, 10.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 12.px
                            }
                        }
                        label {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = certTestOnly
                                onChange = { certTestOnly = it.target.checked }
                            }
                            +"Test issuer"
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
                            +"Upload .pem / .crt / .der"
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = ".pem,.crt,.cer,.der"
                                css { display = None.none }
                                onChange = { ev ->
                                    val file = ev.target.files?.item(0)
                                    if (file != null) {
                                        readFileBytes(file) { bytes ->
                                            val asText = bytes.decodeToString()
                                            if (asText.contains("-----BEGIN")) {
                                                importCertText(asText, certDisplayName, certTestOnly)
                                            } else {
                                                importCertText(bytes.toHex(), certDisplayName, certTestOnly)
                                            }
                                        }
                                    }
                                    ev.target.value = ""
                                }
                            }
                        }
                    }
                    textarea {
                        placeholder = "Paste X.509 certificate(s) in PEM, Base64/Base64Url, or Hex DER format..."
                        value = certPasteText
                        onChange = { certPasteText = it.target.value }
                        rows = 4
                        css {
                            width = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 8.px
                            padding = 10.px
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
                                padding = Padding(7.px, 16.px)
                                borderRadius = 8.px
                                border = None.none
                                background = Color(VerifierColors.EMERALD_600)
                                color = Color("#ffffff")
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            disabled = certPasteText.isBlank()
                            onClick = { importCertText(certPasteText, certDisplayName, certTestOnly) }
                            +"Import X.509 Certificate"
                        }
                    }
                } else {
                    div {
                        css { display = Display.flex; gap = 12.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                        input {
                            type = "text".unsafeCast<InputType>()
                            placeholder = "Optional VICAL label (defaults to vicalProvider)"
                            value = vicalDisplayName
                            onChange = { vicalDisplayName = it.target.value }
                            css {
                                flexGrow = web.cssom.number(1.0)
                                minWidth = 220.px
                                background = Color(VerifierColors.SLATE_900)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                borderRadius = 6.px
                                padding = Padding(7.px, 10.px)
                                color = Color(VerifierColors.SLATE_100)
                                fontSize = 12.px
                            }
                        }
                        label {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; fontSize = 12.px; color = Color(VerifierColors.SLATE_300); cursor = Cursor.pointer }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = vicalTestOnly
                                onChange = { vicalTestOnly = it.target.checked }
                            }
                            +"Test VICAL"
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
                            +"Upload .vical / .cbor / .bin"
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = ".vical,.cbor,.bin,.cose"
                                css { display = None.none }
                                onChange = { ev ->
                                    val file = ev.target.files?.item(0)
                                    if (file != null) {
                                        readFileBytes(file) { bytes ->
                                            importVicalBytes(bytes, vicalDisplayName, vicalTestOnly)
                                        }
                                    }
                                    ev.target.value = ""
                                }
                            }
                        }
                    }
                    textarea {
                        placeholder = "Paste CBOR COSE_Sign1 VICAL in Hex, Base64, or Base64Url format (signature verified via SignedVical.parse)..."
                        value = vicalPasteText
                        onChange = { vicalPasteText = it.target.value }
                        rows = 4
                        css {
                            width = 100.pct
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 8.px
                            padding = 10.px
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
                                padding = Padding(7.px, 16.px)
                                borderRadius = 8.px
                                border = None.none
                                background = Color(VerifierColors.EMERALD_600)
                                color = Color("#ffffff")
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            disabled = vicalPasteText.isBlank()
                            onClick = {
                                try {
                                    val bytes = org.multipaz.tools.frontend.decodeInputToBytes(vicalPasteText.trim())
                                    importVicalBytes(bytes, vicalDisplayName, vicalTestOnly)
                                } catch (e: Throwable) {
                                    errorMsg = "Failed to decode VICAL input: ${e.message ?: e.toString()}"
                                }
                            }
                            +"Review & Import VICAL"
                        }
                    }

                    val pendingVical = pendingVicalImport
                    if (pendingVical != null) {
                        div {
                            css {
                                background = Color("#1e1b4b")
                                border = Border(1.px, LineStyle.solid, Color("#818cf8"))
                                borderRadius = 10.px
                                padding = 14.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 8.px
                            }
                            div {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#e0e7ff") }
                                +"Confirm VICAL Provider Trust (${pendingVical.certCount} IACA certificate(s))"
                            }
                            div {
                                css { fontSize = 11.px; color = Color("#fde68a"); background = Color("#78350f"); borderRadius = 6.px; padding = Padding(6.px, 10.px) }
                                +"Self-contained COSE signature only: the VICAL provider root has NOT been verified against a trusted root store. Confirm the SHA-256 fingerprint out-of-band before importing."
                            }
                            if (pendingVical.warnings.isNotEmpty()) {
                                pendingVical.warnings.forEach { warn ->
                                    div {
                                        css { fontSize = 11.px; color = Color("#fecaca"); background = Color("#450a0a"); borderRadius = 6.px; padding = Padding(6.px, 10.px) }
                                        +"⚠ $warn"
                                    }
                                }
                            }
                            div {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_100); fontFamily = FontFamily.monospace; display = Display.flex; flexDirection = FlexDirection.column; gap = 3.px }
                                div { +"Provider: ${pendingVical.provider} (v${pendingVical.version}) • Label: ${pendingVical.effectiveName}" }
                                div { +"Issued: ${formatInstantShort(pendingVical.date)} • NextUpdate: ${formatInstantShort(pendingVical.nextUpdate)} • NotAfter: ${formatInstantShort(pendingVical.notAfter)}" }
                                div { +"Signer Subject: ${pendingVical.signerSubject}" }
                                div { +"Signer Issuer: ${pendingVical.signerIssuer}" }
                                div { +"Signer Valid: ${formatInstantShort(pendingVical.signerNotBefore)} → ${formatInstantShort(pendingVical.signerNotAfter)}" }
                                div { +"Signer SHA-256: ${pendingVical.signerFingerprintSha256}" }
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.flexEnd; gap = 8.px }
                                button {
                                    css {
                                        padding = Padding(6.px, 12.px)
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SLATE_300)
                                        fontSize = 12.px
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        pendingVical.rawBytes.fill(0)
                                        pendingVicalImport = null
                                    }
                                    +"Cancel"
                                }
                                button {
                                    css {
                                        padding = Padding(6.px, 14.px)
                                        borderRadius = 6.px
                                        border = None.none
                                        background = Color(VerifierColors.EMERALD_600)
                                        color = Color("#ffffff")
                                        fontSize = 12.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        val rt = props.runtime
                                        if (rt != null) {
                                            mainScope.launch {
                                                try {
                                                    rt.userTrustManager.addVical(
                                                        encodedSignedVical = ByteString(pendingVical.rawBytes),
                                                        metadata = TrustMetadata(
                                                            displayName = pendingVical.effectiveName,
                                                            testOnly = pendingVical.isTestOnly,
                                                        ),
                                                    )
                                                    val importedCount = pendingVical.certCount
                                                    val importedName = pendingVical.effectiveName
                                                    pendingVical.rawBytes.fill(0)
                                                    pendingVicalImport = null
                                                    vicalPasteText = ""
                                                    vicalDisplayName = ""
                                                    statusMsg = "Imported $importedCount IACA certificates from '$importedName' (COSE signature checked against embedded provider cert)"
                                                    props.onEntriesChanged()
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Error) {
                                                    throw e
                                                } catch (e: Throwable) {
                                                    errorMsg = "Failed to import VICAL: ${e.message ?: e}"
                                                }
                                            }
                                        }
                                    }
                                    +"Trust & Import VICAL"
                                }
                            }
                        }
                    }
                }
            }

            fun ChildrenBuilder.renderTrustEntryCard(entry: TrustEntry, readOnly: Boolean, dimmed: Boolean) {
                div {
                    key = entry.identifier
                    css {
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 10.px
                        padding = 12.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 8.px
                        if (dimmed) {
                            opacity = number(0.55)
                        }
                    }

                    div {
                        css {
                            display = Display.flex
                            justifyContent = JustifyContent.spaceBetween
                            alignItems = AlignItems.center
                            flexWrap = FlexWrap.wrap
                            gap = 8.px
                        }
                        div {
                            css {
                                display = Display.flex
                                alignItems = AlignItems.center
                                gap = 8.px
                                flexWrap = FlexWrap.wrap
                            }
                            if (readOnly) {
                                span {
                                    css {
                                        background = Color("#1e3a8a")
                                        color = Color(VerifierColors.SKY_400)
                                        padding = Padding(2.px, 8.px)
                                        borderRadius = 6.px
                                        fontSize = 10.px
                                        fontWeight = FontWeight.bold
                                    }
                                    +"BUILT-IN"
                                }
                            }
                            span {
                                css {
                                    background = Color(
                                        when (entry) {
                                            is TrustEntryVical -> "#312e81"
                                            is TrustEntryX509Cert -> "#064e3b"
                                            is TrustEntryRical -> "#78350f"
                                        }
                                    )
                                    color = Color(VerifierColors.SLATE_100)
                                    padding = Padding(2.px, 8.px)
                                    borderRadius = 6.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +when (entry) {
                                    is TrustEntryVical -> "VICAL"
                                    is TrustEntryX509Cert -> "X.509"
                                    is TrustEntryRical -> "RICAL"
                                }
                            }

                            if (!readOnly && editingId == entry.identifier) {
                                input {
                                    type = "text".unsafeCast<InputType>()
                                    value = editingName
                                    onChange = { editingName = it.target.value }
                                    css {
                                        background = Color(VerifierColors.SLATE_900)
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.BLUE_500))
                                        borderRadius = 6.px
                                        padding = Padding(3.px, 8.px)
                                        color = Color(VerifierColors.SLATE_100)
                                        fontSize = 13.px
                                    }
                                }
                                button {
                                    css {
                                        padding = Padding(3.px, 8.px)
                                        borderRadius = 6.px
                                        border = None.none
                                        background = Color(VerifierColors.EMERALD_600)
                                        color = Color("#ffffff")
                                        fontSize = 11.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    onClick = {
                                        val rt = props.runtime
                                        if (rt != null) {
                                            mainScope.launch {
                                                try {
                                                    rt.userTrustManager.updateMetadata(
                                                        entry,
                                                        entry.metadata.copy(
                                                            displayName = editingName.trim().ifEmpty { null }
                                                        ),
                                                    )
                                                    editingId = null
                                                    props.onEntriesChanged()
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Error) {
                                                    throw e
                                                } catch (e: Throwable) {
                                                    errorMsg = "Failed to update display name: ${e.message}"
                                                }
                                            }
                                        }
                                    }
                                    +"Save"
                                }
                            } else {
                                span {
                                    css {
                                        fontSize = 14.px
                                        fontWeight = FontWeight.bold
                                        color = Color(VerifierColors.SLATE_100)
                                    }
                                    +(entry.metadata.displayName ?: "(Unnamed entry)")
                                }
                                if (entry.metadata.testOnly) {
                                    span {
                                        css {
                                            background = Color("#78350f")
                                            color = Color(VerifierColors.AMBER_400)
                                            padding = Padding(2.px, 6.px)
                                            borderRadius = 4.px
                                            fontSize = 10.px
                                            fontWeight = FontWeight.bold
                                        }
                                        +"TEST ONLY"
                                    }
                                }
                                if (!readOnly) {
                                    button {
                                        css {
                                            background = Color("transparent")
                                            border = None.none
                                            color = Color(VerifierColors.SLATE_400)
                                            fontSize = 11.px
                                            cursor = Cursor.pointer
                                        }
                                        onClick = {
                                            editingId = entry.identifier
                                            editingName = entry.metadata.displayName ?: ""
                                        }
                                        +"Rename"
                                    }
                                }
                            }
                        }

                        div {
                            css { display = Display.flex; gap = 6.px }
                            when (entry) {
                                is TrustEntryX509Cert -> {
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
                                        onClick = { props.onOpenX509Inspector(entry.certificate.toPem()) }
                                        +"Inspect /x509"
                                    }
                                }
                                is TrustEntryVical -> {
                                    val isExp = entry.identifier in expandedVicals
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
                                        onClick = {
                                            if (!isExp) {
                                                ensureVicalDecoded(entry)
                                                expandedVicals = expandedVicals + entry.identifier
                                            } else {
                                                expandedVicals = expandedVicals - entry.identifier
                                            }
                                        }
                                        +if (isExp) "Hide Certificates" else "Show Certificates"
                                    }
                                }
                                else -> Unit
                            }

                            if (!readOnly) {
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
                                    onClick = {
                                        val rt = props.runtime
                                        if (rt != null) {
                                            mainScope.launch {
                                                try {
                                                    rt.userTrustManager.deleteEntry(entry)
                                                    statusMsg = "Deleted entry."
                                                    props.onEntriesChanged()
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Error) {
                                                    throw e
                                                } catch (e: Throwable) {
                                                    errorMsg = "Failed to delete entry: ${e.message ?: e}"
                                                }
                                            }
                                        }
                                    }
                                    +"Delete"
                                }
                            }
                        }
                    }

                    when (entry) {
                        is TrustEntryX509Cert -> {
                            div {
                                css {
                                    fontSize = 11.px
                                    color = Color(VerifierColors.SLATE_400)
                                    fontFamily = FontFamily.monospace
                                }
                                +(
                                    "Subject: ${entry.certificate.subject.name} • Valid: " +
                                        "${formatInstantShort(entry.certificate.validityNotBefore)} → " +
                                        "${formatInstantShort(entry.certificate.validityNotAfter)} • SKI: " +
                                        "${entry.certificate.subjectKeyIdentifier?.toHex() ?: "—"}"
                                    )
                            }
                        }
                        is TrustEntryVical -> {
                            val preview = decodedVicals[entry.identifier]
                            if (preview == null) {
                                div {
                                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                    +(
                                        "Size: ${entry.encodedSignedVical.size} bytes " +
                                            "(click Show Certificates to inspect entries)"
                                        )
                                }
                            } else if (preview.error != null) {
                                div {
                                    css { fontSize = 11.px; color = Color(VerifierColors.RED_400) }
                                    +"Could not decode VICAL details: ${preview.error}"
                                }
                            } else {
                                div {
                                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                    +(
                                        "Provider: ${preview.provider} • v${preview.version} • Issued: " +
                                            "${formatInstantShort(preview.date)} • Next Update: " +
                                            "${formatInstantShort(preview.nextUpdate)} • " +
                                            "${preview.certs.size} IACA certs"
                                        )
                                }
                                if (entry.identifier in expandedVicals) {
                                    div {
                                        css {
                                            display = Display.flex
                                            flexDirection = FlexDirection.column
                                            gap = 6.px
                                            marginTop = 4.px
                                            paddingLeft = 10.px
                                            borderLeft = Border(2.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                        }
                                        preview.certs.forEachIndexed { idx, info ->
                                            div {
                                                key = "$idx-${info.ski.toHex()}"
                                                css {
                                                    background = Color(VerifierColors.SLATE_900)
                                                    borderRadius = 6.px
                                                    padding = 8.px
                                                    display = Display.flex
                                                    justifyContent = JustifyContent.spaceBetween
                                                    alignItems = AlignItems.center
                                                    gap = 8.px
                                                    fontSize = 11.px
                                                }
                                                div {
                                                    div {
                                                        css {
                                                            fontWeight = FontWeight.bold
                                                            color = Color(VerifierColors.SLATE_100)
                                                        }
                                                        +(info.issuingAuthority ?: info.certificate.subject.name)
                                                        if (!info.issuingCountry.isNullOrBlank()) {
                                                            +" (${info.issuingCountry})"
                                                        }
                                                    }
                                                    div {
                                                        css { color = Color(VerifierColors.SLATE_400) }
                                                        +(
                                                            "DocTypes: ${info.docTypes.joinToString(", ")} • Valid: " +
                                                                "${formatInstantShort(info.notBefore)} → " +
                                                                formatInstantShort(info.notAfter)
                                                            )
                                                    }
                                                }
                                                button {
                                                    css {
                                                        padding = Padding(3.px, 8.px)
                                                        borderRadius = 6.px
                                                        border = Border(
                                                            1.px,
                                                            LineStyle.solid,
                                                            Color(VerifierColors.SLATE_600),
                                                        )
                                                        background = Color(VerifierColors.SLATE_800)
                                                        color = Color(VerifierColors.SKY_400)
                                                        fontSize = 10.px
                                                        cursor = Cursor.pointer
                                                    }
                                                    onClick = { props.onOpenX509Inspector(info.certificate.toPem()) }
                                                    +"Inspect"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        is TrustEntryRical -> {
                            div {
                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                +"Size: ${entry.encodedSignedRical.size} bytes"
                            }
                        }
                    }
                }
            }

            if (props.builtInEntries.isNotEmpty()) {
                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 8.px
                    }
                    h4 {
                        css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"Built-in Trust Points (Server Configured — ${props.builtInEntries.size})"
                    }
                    label {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            gap = 6.px
                            fontSize = 12.px
                            color = Color(VerifierColors.SLATE_300)
                            cursor = Cursor.pointer
                        }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = props.builtInEnabled
                            onChange = { ev -> props.onToggleBuiltInEnabled(ev.target.checked) }
                        }
                        +"Use built-in trust points"
                    }
                }
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                    props.builtInEntries.forEach { entry ->
                        renderTrustEntryCard(entry = entry, readOnly = true, dimmed = !props.builtInEnabled)
                    }
                }
            }

            // Stored Trusted Issuers list
            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                }
                h4 {
                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"Custom Trust Points (Browser Local — ${props.entries.size})"
                }
                if (props.entries.isNotEmpty()) {
                    button {
                        css {
                            padding = Padding(5.px, 10.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                            background = Color("#450a0a")
                            color = Color("#fecaca")
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            val rt = props.runtime
                            val confirmMsg = "Remove all ${props.entries.size} custom trusted issuer entries?"
                            if (rt != null && kotlinx.browser.window.confirm(confirmMsg)) {
                                mainScope.launch {
                                    try {
                                        rt.userTrustManager.deleteAll()
                                        statusMsg = "Cleared all custom trusted issuer entries."
                                        props.onEntriesChanged()
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Error) {
                                        throw e
                                    } catch (e: Throwable) {
                                        errorMsg = "Failed to clear entries: ${e.message ?: e}"
                                    }
                                }
                            }
                        }
                        +"Clear All"
                    }
                }
            }

            if (props.entries.isEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.dashed, Color(VerifierColors.SLATE_600))
                        borderRadius = 10.px
                        padding = 20.px
                        color = Color(VerifierColors.SLATE_400)
                        fontSize = 12.px
                    }
                    if (props.builtInEnabled && props.builtInEntries.isNotEmpty()) {
                        +(
                            "No custom trusted issuers configured in this browser. Server-configured built-in trust " +
                                "points above remain active; import additional X.509 IACAs or VICALs above."
                            )
                    } else {
                        +(
                            "No active custom trusted issuers configured yet. Returned credentials will show as " +
                                "Untrusted unless built-in trust points are enabled or you import an X.509 IACA " +
                                "certificate or signed VICAL above."
                            )
                    }
                }
            } else {
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }
                    props.entries.forEach { entry ->
                        renderTrustEntryCard(entry = entry, readOnly = false, dimmed = false)
                    }
                }
            }
        }
    }
}
