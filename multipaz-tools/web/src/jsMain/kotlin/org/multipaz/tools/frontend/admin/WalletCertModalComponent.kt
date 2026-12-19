@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.admin

import emotion.react.css
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.issuer.TrustedWalletDto
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.util.toHex
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useEffect
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxShadow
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
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.html.HTMLInputElement
import web.html.HTMLTextAreaElement
import web.html.InputType
import kotlin.time.Instant

external interface WalletCertModalProps : Props {
    var isOpen: Boolean
    var existingWallet: TrustedWalletDto?
    var onClose: () -> Unit
    var onSaved: (TrustedWalletDto) -> Unit
}

private data class ParsedCertPreview(
    val normalizedPem: String,
    val subject: String,
    val algorithm: String,
    val validUntilIso: String,
    val sha256Fingerprint: String?,
)

/**
 * Parses a single X.509 certificate from either PEM text or raw DER bytes (converting DER to PEM),
 * rejecting private keys, multi-certificate bundles, and malformed inputs.
 */
internal fun parseClientX509CertToPem(
    rawText: String? = null,
    rawBytes: ByteArray? = null,
): Result<Pair<String, X509Cert>> = runCatching {
    if (rawBytes != null) {
        val asText = try {
            rawBytes.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            null
        }
        if (asText != null && asText.contains("-----BEGIN ")) {
            return@runCatching parseSinglePemCert(asText)
        }
        require(rawBytes.isNotEmpty() && rawBytes.size <= 64 * 1024) {
            "Certificate file must be between 1 byte and 64 KiB."
        }
        val cert = X509Cert(ByteString(rawBytes))
        // Eagerly parse public key to reject unsupported or corrupted SPKI blocks.
        cert.publicKey
        require(cert.validityNotAfter >= cert.validityNotBefore) {
            "Certificate validityNotAfter precedes validityNotBefore."
        }
        cert.toPem() to cert
    } else {
        parseSinglePemCert(rawText.orEmpty())
    }
}

private fun parseSinglePemCert(rawPem: String): Pair<String, X509Cert> {
    val trimmed = rawPem.trim()
    require(trimmed.isNotEmpty()) { "Certificate PEM is required." }
    require(!trimmed.contains("PRIVATE KEY", ignoreCase = true)) {
        "Private keys are not allowed — paste or upload a public X.509 certificate only."
    }
    require(trimmed.length <= 64 * 1024) { "Certificate input exceeds 64 KiB." }
    val lines = trimmed.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
    require(
        lines.size >= 3 &&
            lines.first() == "-----BEGIN CERTIFICATE-----" &&
            lines.last() == "-----END CERTIFICATE-----" &&
            lines.subList(1, lines.size - 1).none {
                it.startsWith("-----") || it.contains("-----BEGIN ") || it.contains("-----END ")
            },
    ) {
        "Must contain exactly one PEM CERTIFICATE block (no bundles or private keys)."
    }
    val cert = X509Cert.fromPem(trimmed)
    cert.publicKey
    require(cert.validityNotAfter >= cert.validityNotBefore) {
        "Certificate validityNotAfter precedes validityNotBefore."
    }
    return cert.toPem() to cert
}

private fun describePublicKey(cert: X509Cert): String = try {
    when (val pk = cert.publicKey) {
        is EcPublicKey -> "EC (${pk.curve.jwkName})"
        is RsaPublicKey -> "RSA (${pk.modulus.size * 8}-bit)"
        else -> pk::class.simpleName ?: "PublicKey"
    }
} catch (_: Throwable) {
    "Unknown"
}

private fun formatInstantDate(instant: Instant): String {
    val dt = instant.toLocalDateTime(TimeZone.UTC)
    return "${dt.year}-${dt.monthNumber.toString().padStart(2, '0')}-${dt.dayOfMonth.toString().padStart(2, '0')}"
}

/**
 * Modal dialog for adding or editing a trusted wallet with both Wallet Attestation and
 * Key Attestation X.509 certificates.
 */
val WalletCertModalComponent: FC<WalletCertModalProps> = FC { props ->
    val editing = props.existingWallet
    // Declare all hooks unconditionally before returning early when props.isOpen is false.
    var walletName by useState(editing?.name.orEmpty())
    var walletCertText by useState(editing?.walletAttestationCert?.certPem.orEmpty())
    var keyCertText by useState(editing?.keyAttestationCert?.certPem.orEmpty())
    var useSameCert by useState(
        editing != null &&
            editing.walletAttestationCert.sha256Fingerprint == editing.keyAttestationCert.sha256Fingerprint
    )
    var walletPreview by useState<ParsedCertPreview?>(null)
    var walletCertError by useState<String?>(null)
    var keyPreview by useState<ParsedCertPreview?>(null)
    var keyCertError by useState<String?>(null)
    var submitError by useState<String?>(null)
    var saving by useState(false)

    // Sync state when modal opens for a different wallet.
    useEffect(props.isOpen, editing?.name) {
        if (!props.isOpen) return@useEffect
        walletName = editing?.name.orEmpty()
        walletCertText = editing?.walletAttestationCert?.certPem.orEmpty()
        keyCertText = editing?.keyAttestationCert?.certPem.orEmpty()
        useSameCert = editing != null &&
            editing.walletAttestationCert.sha256Fingerprint == editing.keyAttestationCert.sha256Fingerprint
        submitError = null
        saving = false
    }

    // Live-parse Wallet Attestation cert.
    useEffect(props.isOpen, walletCertText) {
        if (!props.isOpen) return@useEffect
        val text = walletCertText.trim()
        if (text.isEmpty()) {
            walletPreview = null
            walletCertError = null
            return@useEffect
        }
        val res = parseClientX509CertToPem(rawText = text)
        res.onSuccess { (pem, cert) ->
            walletCertError = null
            val base = ParsedCertPreview(
                normalizedPem = pem,
                subject = cert.subject.name,
                algorithm = describePublicKey(cert),
                validUntilIso = formatInstantDate(cert.validityNotAfter),
                sha256Fingerprint = null,
            )
            walletPreview = base
            mainScope.launch {
                val fp = try {
                    Crypto.digest(Algorithm.SHA256, cert.encoded).toHex().uppercase().chunked(2).joinToString(":")
                } catch (_: Throwable) {
                    null
                }
                if (walletCertText.trim() == text) {
                    walletPreview = base.copy(sha256Fingerprint = fp)
                }
            }
        }.onFailure { err ->
            walletPreview = null
            walletCertError = err.message ?: "Invalid X.509 certificate."
        }
    }

    val effectiveKeyCertText = if (useSameCert) walletCertText else keyCertText

    // Live-parse Key Attestation cert.
    useEffect(props.isOpen, effectiveKeyCertText, useSameCert) {
        if (!props.isOpen) return@useEffect
        val text = effectiveKeyCertText.trim()
        if (text.isEmpty()) {
            keyPreview = null
            keyCertError = null
            return@useEffect
        }
        val res = parseClientX509CertToPem(rawText = text)
        res.onSuccess { (pem, cert) ->
            keyCertError = null
            val base = ParsedCertPreview(
                normalizedPem = pem,
                subject = cert.subject.name,
                algorithm = describePublicKey(cert),
                validUntilIso = formatInstantDate(cert.validityNotAfter),
                sha256Fingerprint = null,
            )
            keyPreview = base
            mainScope.launch {
                val fp = try {
                    Crypto.digest(Algorithm.SHA256, cert.encoded).toHex().uppercase().chunked(2).joinToString(":")
                } catch (_: Throwable) {
                    null
                }
                if (effectiveKeyCertText.trim() == text) {
                    keyPreview = base.copy(sha256Fingerprint = fp)
                }
            }
        }.onFailure { err ->
            keyPreview = null
            keyCertError = err.message ?: "Invalid X.509 certificate."
        }
    }

    if (!props.isOpen) return@FC

    fun handleCertFileSelected(file: dynamic, onPemLoaded: (String) -> Unit, onError: (String) -> Unit) {
        if (file == null) return
        val size = (file.size as? Number)?.toLong() ?: 0L
        if (size <= 0L || size > 64L * 1024L) {
            onError("Certificate file must be between 1 byte and 64 KiB.")
            return
        }
        val reader: dynamic = js("new FileReader()")
        reader.onload = {
            val arrayBuffer = reader.result
            val uint8 = js("new Uint8Array(arrayBuffer)")
            val len = (uint8.length as Number).toInt()
            val bytes = ByteArray(len) { idx -> (uint8[idx] as Number).toByte() }
            parseClientX509CertToPem(rawBytes = bytes)
                .onSuccess { (pem, _) -> onPemLoaded(pem) }
                .onFailure { err -> onError(err.message ?: "Failed to parse certificate file.") }
        }
        reader.onerror = { onError("Failed to read certificate file.") }
        reader.readAsArrayBuffer(file)
    }

    val canSave = !saving &&
        walletName.trim().isNotEmpty() &&
        walletPreview != null &&
        keyPreview != null &&
        walletCertError == null &&
        keyCertError == null

    div {
        css {
            position = Position.fixed
            top = 0.px
            left = 0.px
            right = 0.px
            bottom = 0.px
            zIndex = integer(1050)
            background = Color("rgba(2, 6, 23, 0.8)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
        }
        onClick = { if (!saving) props.onClose() }

        div {
            css {
                width = 100.pct
                maxWidth = 760.px
                maxHeight = 92.vh
                overflowY = "auto".unsafeCast<Overflow>()
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#475569"))
                borderRadius = 14.px
                padding = 24.px
                boxSizing = BoxSizing.borderBox
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.6)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 18.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 16.px
                }
            }
            onClick = { it.stopPropagation() }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 10.px
                }
                h3 {
                    css { margin = 0.px; fontSize = 19.px; color = Color("#f1f5f9") }
                    +(if (editing == null) "Add Trusted Wallet" else "Edit Trusted Wallet — ${editing.name}")
                }
                button {
                    disabled = saving
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color("#94a3b8")
                        fontSize = 18.px
                        cursor = Cursor.pointer
                        hover { color = Color("#f1f5f9") }
                    }
                    onClick = { props.onClose() }
                    +"✕"
                }
            }

            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                label {
                    css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                    +"Wallet Name *"
                }
                input {
                    type = "text".unsafeCast<InputType>()
                    value = walletName
                    placeholder = "e.g., Multipaz Wallet"
                    css {
                        background = Color("#0f172a")
                        color = Color("#f1f5f9")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 12.px)
                        fontSize = 14.px
                    }
                    onChange = { walletName = it.target.unsafeCast<HTMLInputElement>().value }
                }
                span {
                    css { fontSize = 12.px; color = Color("#94a3b8") }
                    +"Unique index name (case-insensitive). Displayed publicly on /issuer."
                }
            }

            div {
                css {
                    display = Display.grid
                    gridTemplateColumns = "repeat(auto-fit, minmax(280px, 1fr))".unsafeCast<GridTemplateColumns>()
                    gap = 14.px
                }

                renderCertInputCard(
                    title = "Wallet Attestation Certificate (X.509) *",
                    hint = "Verifies OAuth-Client-Attestation JWTs at /par and /token.",
                    text = walletCertText,
                    disabledInput = false,
                    error = walletCertError,
                    preview = walletPreview,
                    onTextChange = { walletCertText = it },
                    onFileSelect = { file ->
                        handleCertFileSelected(
                            file = file,
                            onPemLoaded = { walletCertText = it; walletCertError = null },
                            onError = { walletCertError = it },
                        )
                    },
                )

                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 8.px }
                    label {
                        css {
                            display = Display.flex
                            alignItems = AlignItems.center
                            gap = 8.px
                            fontSize = 12.px
                            color = Color("#93c5fd")
                            cursor = Cursor.pointer
                        }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = useSameCert
                            onChange = { e ->
                                val next = e.target.unsafeCast<HTMLInputElement>().checked
                                useSameCert = next
                                if (!next && keyCertText.isBlank()) {
                                    keyCertText = walletCertText
                                }
                            }
                        }
                        +"Use same certificate as Wallet Attestation"
                    }
                    renderCertInputCard(
                        title = "Key Attestation Certificate (X.509) *",
                        hint = "Verifies key-attestation+jwt at /credential (bound to this wallet).",
                        text = effectiveKeyCertText,
                        disabledInput = useSameCert,
                        error = keyCertError,
                        preview = keyPreview,
                        onTextChange = { keyCertText = it },
                        onFileSelect = { file ->
                            handleCertFileSelected(
                                file = file,
                                onPemLoaded = { keyCertText = it; keyCertError = null },
                                onError = { keyCertError = it },
                            )
                        },
                    )
                }
            }

            if (submitError != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 14.px)
                        fontSize = 13.px
                        color = Color("#fca5a5")
                    }
                    +submitError!!
                }
            }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.flexEnd
                    gap = 10.px
                    flexWrap = FlexWrap.wrap
                    paddingTop = 4.px
                }
                button {
                    disabled = saving
                    css {
                        background = Color("#0f172a")
                        color = Color("#e2e8f0")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 8.px
                        padding = Padding(10.px, 16.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { props.onClose() }
                    +"Cancel"
                }
                button {
                    disabled = !canSave
                    css {
                        background = Color(if (canSave) "#2563eb" else "#334155")
                        color = Color(if (canSave) "#ffffff" else "#94a3b8")
                        border = None.none
                        borderRadius = 8.px
                        padding = Padding(10.px, 18.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = if (canSave) Cursor.pointer else Cursor.notAllowed
                        hover {
                            if (canSave) background = Color("#1d4ed8")
                        }
                    }
                    onClick = {
                        if (canSave) {
                            saving = true
                            submitError = null
                            val nameVal = walletName.trim()
                            val wPem = walletPreview!!.normalizedPem
                            val kPem = keyPreview!!.normalizedPem
                            mainScope.launch {
                                try {
                                    val saved = if (editing == null) {
                                        AdminApiClient.addWallet(nameVal, wPem, kPem)
                                    } else {
                                        AdminApiClient.updateWallet(
                                            existingName = editing.name,
                                            newName = if (nameVal != editing.name) nameVal else null,
                                            walletCertPem = wPem,
                                            keyCertPem = kPem,
                                        )
                                    }
                                    props.onSaved(saved)
                                } catch (e: Throwable) {
                                    submitError = e.message ?: "Failed to save wallet."
                                } finally {
                                    saving = false
                                }
                            }
                        }
                    }
                    +(if (saving) "Saving…" else if (editing == null) "Save Wallet" else "Save Changes")
                }
            }
        }
    }
}

private fun ChildrenBuilder.renderCertInputCard(
    title: String,
    hint: String,
    text: String,
    disabledInput: Boolean,
    error: String?,
    preview: ParsedCertPreview?,
    onTextChange: (String) -> Unit,
    onFileSelect: (dynamic) -> Unit,
) {
    div {
        css {
            background = Color("#0f172a")
            border = Border(
                1.px,
                LineStyle.solid,
                Color(if (error != null) "#dc2626" else if (preview != null) "#059669" else "#334155"),
            )
            borderRadius = 10.px
            padding = 12.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 8.px
            opacity = if (disabledInput) number(0.72) else number(1.0)
        }
        div {
            css {
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                gap = 8.px
                flexWrap = FlexWrap.wrap
            }
            label {
                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }
                +title
            }
            if (!disabledInput) {
                label {
                    css {
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        color = Color("#93c5fd")
                        background = Color("#1e293b")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 6.px
                        padding = Padding(4.px, 8.px)
                        cursor = Cursor.pointer
                    }
                    +"Upload .pem / .crt / .der"
                    input {
                        type = "file".unsafeCast<InputType>()
                        accept = ".pem,.crt,.cer,.der"
                        css { display = "none".unsafeCast<Display>() }
                        onChange = { e ->
                            val inputEl = e.target.unsafeCast<HTMLInputElement>()
                            val file = inputEl.files?.item(0)
                            if (file != null) onFileSelect(file)
                            inputEl.value = ""
                        }
                    }
                }
            }
        }
        span {
            css { fontSize = 11.px; color = Color("#94a3b8") }
            +hint
        }
        textarea {
            rows = 6
            disabled = disabledInput
            value = text
            placeholder = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
            css {
                width = 100.pct
                boxSizing = BoxSizing.borderBox
                background = Color("#020617")
                color = Color("#e2e8f0")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 6.px
                padding = 8.px
                fontFamily = FontFamily.monospace
                fontSize = 11.px
                resize = web.cssom.Resize.vertical
            }
            onChange = { onTextChange(it.target.unsafeCast<HTMLTextAreaElement>().value) }
        }
        if (error != null) {
            span {
                css { fontSize = 11.px; color = Color("#fca5a5") }
                +error
            }
        } else if (preview != null) {
            div {
                css {
                    background = Color("rgba(16, 185, 129, 0.08)")
                    border = Border(1.px, LineStyle.solid, Color("#065f46"))
                    borderRadius = 6.px
                    padding = Padding(8.px, 10.px)
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 3.px
                    fontSize = 11.px
                    color = Color("#d1fae5")
                }
                div { +"Subject: ${preview.subject}" }
                div { +"Algorithm: ${preview.algorithm} · Valid until ${preview.validUntilIso}" }
                if (preview.sha256Fingerprint != null) {
                    code {
                        css {
                            fontFamily = FontFamily.monospace
                            fontSize = 10.px
                            color = Color("#6ee7b7")
                            wordBreak = WordBreak.breakAll
                        }
                        +"SHA-256: ${preview.sha256Fingerprint}"
                    }
                }
            }
        }
    }
}
