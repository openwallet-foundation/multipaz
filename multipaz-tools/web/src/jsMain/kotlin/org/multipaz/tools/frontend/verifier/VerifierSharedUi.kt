@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isNotEmpty
import org.multipaz.crypto.X509CertChain
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationStatus
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import react.ChildrenBuilder
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h4
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import web.cssom.AlignItems
import web.cssom.Auto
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
import web.cssom.Padding
import web.cssom.TextAlign
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.file.File
import web.file.FileReader
import web.html.InputType
import kotlin.time.Instant

/**
 * Formats an [Instant] in ISO-8601 UTC (`YYYY-MM-DD HH:MM:SSZ`), or `"—"` when `null`.
 */
internal fun formatInstant(instant: Instant?): String {
    if (instant == null) return "—"
    val ldt = instant.toLocalDateTime(TimeZone.UTC)
    val month = ldt.monthNumber.toString().padStart(2, '0')
    val day = ldt.dayOfMonth.toString().padStart(2, '0')
    val hour = ldt.hour.toString().padStart(2, '0')
    val min = ldt.minute.toString().padStart(2, '0')
    val sec = ldt.second.toString().padStart(2, '0')
    return "${ldt.year}-$month-$day $hour:$min:${sec}Z"
}

/**
 * Formats an epoch millisecond timestamp in UTC, or `"—"` when non-positive.
 */
internal fun formatTimestampMs(epochMs: Long): String {
    if (epochMs <= 0L) return "—"
    return formatInstant(Instant.fromEpochMilliseconds(epochMs))
}

private val SAFE_RASTER_DATA_URI_PREFIX_REGEX = Regex(
    "^data:image/(?:jpeg|jpg|png|webp|gif);base64,",
    RegexOption.IGNORE_CASE,
)
private val ASCII_WHITESPACE_REGEX = Regex("\\s+")
private const val MAX_RASTER_IMAGE_ENCODED_CHARS = 7_000_000
private const val MAX_RASTER_IMAGE_BYTES = 5 * 1024 * 1024

/**
 * Sniffs safe raster image magic bytes (JPEG / PNG / GIF / WebP) and returns its MIME type, or `null`.
 */
internal fun detectImageMime(bytes: ByteArray): String? {
    if (bytes.size < 4) return null
    val b0 = bytes[0].toInt() and 0xFF
    val b1 = bytes[1].toInt() and 0xFF
    val b2 = bytes[2].toInt() and 0xFF
    val b3 = bytes[3].toInt() and 0xFF
    if (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF) return "image/jpeg"
    if (b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47) return "image/png"
    if (bytes.size >= 6 &&
        b0 == 0x47 && b1 == 0x49 && b2 == 0x46 && b3 == 0x38 &&
        ((bytes[4].toInt() and 0xFF) == 0x37 || (bytes[4].toInt() and 0xFF) == 0x39) &&
        (bytes[5].toInt() and 0xFF) == 0x61
    ) {
        return "image/gif"
    }
    if (bytes.size >= 12 &&
        b0 == 0x52 && b1 == 0x49 && b2 == 0x46 && b3 == 0x46 &&
        (bytes[8].toInt() and 0xFF) == 0x57 &&
        (bytes[9].toInt() and 0xFF) == 0x45 &&
        (bytes[10].toInt() and 0xFF) == 0x42 &&
        (bytes[11].toInt() and 0xFF) == 0x50
    ) {
        return "image/webp"
    }
    return null
}

/**
 * Decodes [rawValue] (raw base64, base64url, or an explicit `data:image/...;base64,...` raster URI),
 * verifies safe raster magic bytes via [detectImageMime], and returns a sanitized `data:<mime>;base64,...`
 * URI, or `null` if [rawValue] is not a valid raster image (e.g. SVG, HTML, oversized, or non-image text).
 */
internal fun decodeSafeRasterImageDataUri(rawValue: String): String? {
    val trimmed = rawValue.trim()
    if (trimmed.length !in 6..MAX_RASTER_IMAGE_ENCODED_CHARS) return null
    val base64Part = if (trimmed.startsWith("data:", ignoreCase = true)) {
        val match = SAFE_RASTER_DATA_URI_PREFIX_REGEX.find(trimmed) ?: return null
        trimmed.substring(match.range.last + 1)
    } else {
        trimmed
    }
    val compact = base64Part.replace(ASCII_WHITESPACE_REGEX, "")
    if (compact.length < 6) return null
    val bytes = try {
        if ('+' in compact || '/' in compact || '=' in compact) {
            try {
                compact.fromBase64()
            } catch (_: Exception) {
                compact.fromBase64Url()
            }
        } else {
            try {
                compact.fromBase64Url()
            } catch (_: Exception) {
                compact.fromBase64()
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Exception) {
        return null
    }
    if (bytes.size !in 4..MAX_RASTER_IMAGE_BYTES) return null
    val mime = detectImageMime(bytes.toByteArray()) ?: return null
    return "data:$mime;base64,${bytes.toBase64()}"
}

/**
 * Renders a small rounded status/category chip badge.
 */
internal fun ChildrenBuilder.badgeChip(text: String, bgHex: String, fgHex: String) {
    span {
        css {
            background = Color(bgHex)
            color = Color(fgHex)
            padding = Padding(2.px, 7.px)
            borderRadius = 10.px
            fontSize = 11.px
            fontWeight = FontWeight.bold
        }
        +text
    }
}

/**
 * Renders the issuer trust evaluation badge and disclaimer banner shared across verifier views.
 */
internal fun ChildrenBuilder.renderTrustBadge(
    trust: TrustResult?,
    hasTrustedIssuers: Boolean,
    onOpenTrustedIssuers: () -> Unit,
    trustAllowed: Boolean = true,
) {
    val trusted = trustAllowed && trust?.isTrusted == true
    val isTestOnly = trusted && trust!!.trustPoints.any { it.metadata.testOnly }
    val disclaimers = if (trusted) {
        trust!!.trustPoints.mapNotNull { it.metadata.disclaimer?.takeIf { d -> d.isNotBlank() } }.distinct()
    } else {
        emptyList()
    }
    val label = when {
        !trustAllowed -> "⚠ Issuer Trust Not Evaluated (Unverified Claims)"
        trust == null && !hasTrustedIssuers -> "Trust Not Checked (No Issuers Added)"
        trust == null -> "Trust Not Evaluated"
        trusted && isTestOnly -> {
            val tpName = trust!!.trustPoints.firstOrNull()?.metadata?.displayName
                ?: trust.trustPoints.firstOrNull()?.certificate?.subject?.commonName
                ?: "Test IACA"
            "⚠ Test Issuer: $tpName"
        }
        trusted -> {
            val tpName = trust!!.trustPoints.firstOrNull()?.metadata?.displayName
                ?: trust.trustPoints.firstOrNull()?.certificate?.subject?.commonName
                ?: "Trusted IACA"
            "✓ Trusted Issuer: $tpName"
        }
        else -> {
            val err = trust.error?.message?.let { ": $it" } ?: ""
            "⚠ Untrusted Issuer$err"
        }
    }
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
        div {
            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
            span {
                css {
                    background = Color(
                        when {
                            !trustAllowed -> "#450a0a"
                            trusted && isTestOnly -> "#78350f"
                            trusted -> "#064e3b"
                            trust == null -> "#334155"
                            else -> "#78350f"
                        }
                    )
                    color = Color(
                        when {
                            !trustAllowed -> "#fca5a5"
                            trusted && isTestOnly -> VerifierColors.AMBER_400
                            trusted -> VerifierColors.EMERALD_400
                            trust == null -> VerifierColors.SLATE_300
                            else -> VerifierColors.AMBER_400
                        }
                    )
                    if (isTestOnly) {
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                    }
                    padding = Padding(3.px, 10.px)
                    borderRadius = 999.px
                    fontSize = 11.px
                    fontWeight = FontWeight.bold
                }
                +label
            }
            if (!trusted && trustAllowed) {
                button {
                    css {
                        background = Color("transparent")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        color = Color(VerifierColors.SKY_400)
                        borderRadius = 6.px
                        padding = Padding(2.px, 8.px)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = { onOpenTrustedIssuers() }
                    +"Manage Trusted Issuers"
                }
            }
        }
        if (disclaimers.isNotEmpty()) {
            div {
                css {
                    background = Color("#451a03")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                    borderRadius = 6.px
                    padding = Padding(4.px, 8.px)
                    fontSize = 11.px
                    color = Color("#fde68a")
                }
                +"Trust Notice: ${disclaimers.joinToString(" • ")}"
            }
        }
    }
}

/**
 * Opens an internal same-origin multipaz-tools path (with optional `#` payload) in a new tab with
 * `noopener,noreferrer`. Returns `false` and skips navigation if [pathWithHash] is unsafe or
 * protocol-relative (`//...`).
 */
internal fun openExternalVerifierTool(pathWithHash: String): Boolean {
    val trimmed = pathWithHash.trim()
    if (!trimmed.startsWith("/") || trimmed.startsWith("//")) {
        return false
    }
    window.open(trimmed, "_blank", "noopener,noreferrer")
    return true
}

/**
 * Builds the `/x509#<payload>` inspector path for the first certificate in [pem], encoding its DER
 * bytes as base64url (falling back to URL-encoded text if pre-parsing fails).
 */
internal fun buildX509InspectorPath(pem: String): String {
    val payload = try {
        parseX509CertChainFromInput(pem).certificates.first().encoded.toBase64Url()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
        js("encodeURIComponent").unsafeCast<(String) -> String>()(pem.trim())
    }
    return "/x509#$payload"
}

/**
 * Renders an X.509 certificate chain breakdown with validity badges and `/x509` inspection links.
 */
internal fun ChildrenBuilder.renderCertChainSection(
    title: String,
    certChain: X509CertChain,
    checkTime: Instant,
    onOpenX509Inspector: (String) -> Unit,
) {
    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
            borderRadius = 8.px
            padding = 10.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
        }
        div {
            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }
            +"$title (${certChain.certificates.size} certificate(s))"
        }
        certChain.certificates.forEachIndexed { idx, cert ->
            val certExpired = checkTime > cert.validityNotAfter
            val certNotYetValid = checkTime < cert.validityNotBefore
            div {
                key = "$idx-${cert.subject.name}"
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 8.px
                    fontSize = 11.px
                    flexWrap = FlexWrap.wrap
                }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                    span {
                        css { fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300) }
                        +"[$idx] ${cert.subject.name} (valid ${formatInstant(cert.validityNotBefore)} → ${formatInstant(cert.validityNotAfter)})"
                    }
                    if (certExpired) {
                        span {
                            css {
                                background = Color("#7f1d1d")
                                color = Color("#fecaca")
                                padding = Padding(1.px, 6.px)
                                borderRadius = 4.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"EXPIRED"
                        }
                    } else if (certNotYetValid) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(1.px, 6.px)
                                borderRadius = 4.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"NOT YET VALID"
                        }
                    }
                }
                button {
                    css {
                        padding = Padding(2.px, 8.px)
                        borderRadius = 5.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        background = Color(VerifierColors.SLATE_900)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 10.px
                        cursor = Cursor.pointer
                    }
                    onClick = { onOpenX509Inspector(cert.toPem()) }
                    +"Inspect /x509"
                }
            }
        }
    }
}

private const val MAX_CERT_FILE_BYTES = 2L * 1024 * 1024

/**
 * Renders the shared clickable Trusted Issuers + manual/X.509 AKI picker used by both the
 * ISO 18013-5 (`issuerIdentifiers`) and OpenID4VP (`trusted_authorities`) verifiers.
 */
internal fun ChildrenBuilder.renderIssuerIdentifiersSection(
    title: String,
    helpText: String,
    wireFormat: String,
    selectedAkis: List<String>,
    targetDocType: String,
    trustedAuthorityOptions: List<TrustedAuthorityOption>,
    expanded: Boolean,
    onToggleExpanded: () -> Unit,
    inputFormat: String,
    onChangeInputFormat: (String) -> Unit,
    customAkiInput: String,
    onChangeCustomAkiInput: (String) -> Unit,
    certPasteInput: String,
    onChangeCertPasteInput: (String) -> Unit,
    showCertExtractor: Boolean,
    onToggleCertExtractor: () -> Unit,
    errorText: String?,
    onChangeError: (String?) -> Unit,
    onChangeSelectedAkis: (List<String>) -> Unit,
    onOpenTrustedIssuers: (() -> Unit)? = null,
) {
    fun optionWireValue(opt: TrustedAuthorityOption): String =
        if (wireFormat == "hex") opt.akiHex else opt.akiBase64Url

    val cleanDocType = targetDocType.trim()
    val sortedOptions = trustedAuthorityOptions.sortedByDescending { opt ->
        cleanDocType.isNotBlank() && cleanDocType in opt.docTypes
    }
    val catalogValues = sortedOptions.map { optionWireValue(it) }.toSet()
    val optionByWire = sortedOptions.associateBy { optionWireValue(it) }
    val customSelected = selectedAkis.filter { it !in catalogValues }

    fun addWireAki(akiHex: String, akiB64: String, clearCustom: Boolean = false, clearCert: Boolean = false) {
        val wireVal = if (wireFormat == "hex") akiHex else akiB64
        when {
            wireVal in selectedAkis -> onChangeError("AKI is already added.")
            selectedAkis.size >= MAX_ISSUER_IDENTIFIER_AKIS -> {
                onChangeError("At most $MAX_ISSUER_IDENTIFIER_AKIS AKIs are supported.")
            }
            else -> {
                onChangeError(null)
                if (clearCustom) onChangeCustomAkiInput("")
                if (clearCert) onChangeCertPasteInput("")
                onChangeSelectedAkis(selectedAkis + wireVal)
            }
        }
    }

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
                textAlign = TextAlign.start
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
                +"${if (expanded) "▼" else "▶"} $title"
            }
            badgeChip(
                text = if (selectedAkis.isEmpty()) "Any" else "${selectedAkis.size} AKI",
                bgHex = if (selectedAkis.isEmpty()) VerifierColors.SLATE_800 else "#064e3b",
                fgHex = if (selectedAkis.isEmpty()) VerifierColors.SLATE_300 else VerifierColors.EMERALD_400,
            )
        }

        if (expanded) {
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                div {
                    css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                    span {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }
                        if (sortedOptions.isNotEmpty()) {
                            +"Active Trusted Issuers (click to toggle)"
                        } else {
                            +"No active Trusted Issuers with SKIs configured."
                        }
                    }
                    div {
                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                        if (sortedOptions.isNotEmpty()) {
                            button {
                                css {
                                    padding = Padding(2.px, 7.px)
                                    borderRadius = 5.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.SKY_400)
                                    fontSize = 10.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    val combined = (selectedAkis + sortedOptions.map { optionWireValue(it) }).distinct()
                                    if (combined.size > MAX_ISSUER_IDENTIFIER_AKIS) {
                                        onChangeError("Added up to $MAX_ISSUER_IDENTIFIER_AKIS AKIs (maximum reached).")
                                        onChangeSelectedAkis(combined.take(MAX_ISSUER_IDENTIFIER_AKIS))
                                    } else {
                                        onChangeError(null)
                                        onChangeSelectedAkis(combined)
                                    }
                                }
                                +"All Trusted"
                            }
                        }
                        if (selectedAkis.isNotEmpty()) {
                            button {
                                css {
                                    padding = Padding(2.px, 7.px)
                                    borderRadius = 5.px
                                    border = Border(1.px, LineStyle.solid, Color("#7f1d1d"))
                                    background = Color("#450a0a")
                                    color = Color("#fca5a5")
                                    fontSize = 10.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    onChangeError(null)
                                    onChangeSelectedAkis(emptyList())
                                }
                                +"Clear"
                            }
                        }
                        if (onOpenTrustedIssuers != null) {
                            button {
                                css {
                                    padding = Padding(2.px, 7.px)
                                    borderRadius = 5.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.EMERALD_400)
                                    fontSize = 10.px
                                    cursor = Cursor.pointer
                                }
                                onClick = { onOpenTrustedIssuers() }
                                +"Manage Trusted Issuers"
                            }
                        }
                    }
                }
                if (sortedOptions.isNotEmpty()) {
                    div {
                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                        sortedOptions.forEach { opt ->
                            val wireVal = optionWireValue(opt)
                            val selected = wireVal in selectedAkis
                            val matchesDoc = cleanDocType.isNotBlank() && cleanDocType in opt.docTypes
                            val matchTag = if (matchesDoc) " [matches]" else ""
                            button {
                                key = "issuer-opt-${opt.akiBase64Url}"
                                this.title = "${opt.label}${if (matchesDoc) " [matches $cleanDocType]" else ""} • AKI: $wireVal"
                                css {
                                    padding = Padding(3.px, 8.px)
                                    borderRadius = 6.px
                                    border = Border(
                                        1.px,
                                        LineStyle.solid,
                                        Color(
                                            when {
                                                selected -> VerifierColors.EMERALD_400
                                                matchesDoc -> VerifierColors.SKY_400
                                                else -> VerifierColors.SLATE_700
                                            }
                                        ),
                                    )
                                    background = Color(if (selected) "#064e3b" else VerifierColors.SLATE_900)
                                    color = Color(if (selected) VerifierColors.EMERALD_400 else VerifierColors.SLATE_300)
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    if (selected) {
                                        onChangeError(null)
                                        onChangeSelectedAkis(selectedAkis.filterNot { it == wireVal })
                                    } else if (selectedAkis.size >= MAX_ISSUER_IDENTIFIER_AKIS) {
                                        onChangeError("At most $MAX_ISSUER_IDENTIFIER_AKIS AKIs are supported.")
                                    } else {
                                        onChangeError(null)
                                        onChangeSelectedAkis(selectedAkis + wireVal)
                                    }
                                }
                                +if (selected) "✓ ${opt.label}$matchTag" else "${opt.label}$matchTag"
                            }
                        }
                    }
                }
            }

            if (selectedAkis.isEmpty()) {
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    +"No AKI restrictions configured (any issuer is accepted by the wallet)."
                }
            } else if (customSelected.isNotEmpty()) {
                div {
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                    customSelected.forEachIndexed { aIdx, aki ->
                        val matchedLabel = optionByWire[aki]?.label
                        div {
                            key = "custom-aki-$aIdx-$aki"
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
                                wordBreak = WordBreak.breakAll
                            }
                            +(if (matchedLabel != null) "$matchedLabel: $aki" else aki)
                            button {
                                this.title = "Remove issuer AKI"
                                css {
                                    background = Color("transparent")
                                    border = None.none
                                    color = Color("#93c5fd")
                                    cursor = Cursor.pointer
                                    padding = 0.px
                                }
                                onClick = {
                                    onChangeError(null)
                                    onChangeSelectedAkis(selectedAkis.filterNot { it == aki })
                                }
                                +"×"
                            }
                        }
                    }
                }
            }

            div {
                css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                select {
                    this.title = "AKI input format"
                    value = inputFormat
                    onChange = { ev ->
                        onChangeError(null)
                        onChangeInputFormat(ev.target.value)
                    }
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 6.px
                        padding = Padding(4.px, 6.px)
                        color = Color(VerifierColors.SLATE_300)
                        fontSize = 11.px
                    }
                    option { value = "base64url"; +"Base64url" }
                    option { value = "hex"; +"Hex" }
                }
                input {
                    type = "text".unsafeCast<InputType>()
                    this.title = if (inputFormat == "base64url") "Base64url trusted authority AKI" else "Hex trusted authority AKI"
                    placeholder = if (inputFormat == "base64url") {
                        "Base64url AKI (e.g. from issuer SKI)"
                    } else {
                        "Hex AKI (e.g. aabbcc... or aa:bb:cc)"
                    }
                    value = customAkiInput
                    onChange = { ev ->
                        onChangeError(null)
                        onChangeCustomAkiInput(ev.target.value)
                    }
                    css {
                        flexGrow = number(1.0)
                        minWidth = 180.px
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
                            val (akiHex, akiB64) = parseIssuerIdentifierAki(customAkiInput, inputFormat)
                            addWireAki(akiHex, akiB64, clearCustom = true)
                        } catch (e: Exception) {
                            onChangeError(e.message ?: "Invalid AKI")
                        }
                    }
                    +"+ Add AKI"
                }
                button {
                    css {
                        padding = Padding(4.px, 10.px)
                        borderRadius = 6.px
                        border = Border(
                            1.px,
                            LineStyle.solid,
                            Color(if (showCertExtractor) VerifierColors.SKY_400 else VerifierColors.SLATE_700),
                        )
                        background = Color(if (showCertExtractor) "#0c4a6e" else VerifierColors.SLATE_900)
                        color = Color(if (showCertExtractor) "#e0f2fe" else VerifierColors.SLATE_300)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = { onToggleCertExtractor() }
                    +if (showCertExtractor) "Hide Cert Extractor" else "Extract from X.509 Cert"
                }
            }

            if (showCertExtractor) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 6.px
                        padding = 8.px
                        display = Display.flex
                        gap = 6.px
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                    }
                    input {
                        type = "text".unsafeCast<InputType>()
                        this.title = "Paste X.509 certificate PEM, Hex, or Base64 to extract SKI"
                        placeholder = "Paste X.509 cert (PEM / Hex / Base64) to extract SKI..."
                        value = certPasteInput
                        onChange = { ev ->
                            onChangeError(null)
                            onChangeCertPasteInput(ev.target.value)
                        }
                        css {
                            flexGrow = number(1.0)
                            minWidth = 200.px
                            background = Color(VerifierColors.SLATE_950)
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
                                val chain = parseX509CertChainFromInput(certPasteInput)
                                val skiBytes = chain.certificates.firstOrNull()?.subjectKeyIdentifier
                                    ?.takeIf { it.size in 1..MAX_ISSUER_IDENTIFIER_AKI_BYTES }
                                    ?: throw IllegalArgumentException("Certificate has no valid SubjectKeyIdentifier")
                                addWireAki(skiBytes.toHex().lowercase(), skiBytes.toBase64Url(), clearCert = true)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Error) {
                                throw e
                            } catch (e: Throwable) {
                                onChangeError(e.message ?: "Failed to parse certificate")
                            }
                        }
                        +"+ Extract AKI"
                    }
                    label {
                        css {
                            padding = Padding(4.px, 10.px)
                            borderRadius = 6.px
                            background = Color(VerifierColors.SLATE_700)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 11.px
                            cursor = Cursor.pointer
                        }
                        +"📁 Cert File"
                        input {
                            type = "file".unsafeCast<InputType>()
                            css { display = None.none }
                            onChange = { ev ->
                                val files = ev.target.asDynamic().files
                                if (files != null && files.length > 0) {
                                    val f = files[0].unsafeCast<File>()
                                    if (f.size.toDouble() > MAX_CERT_FILE_BYTES) {
                                        onChangeError("Certificate file exceeds maximum allowed size (2 MiB)")
                                    } else {
                                        val r = FileReader()
                                        r.asDynamic().onload = {
                                            try {
                                                val buf = r.result.unsafeCast<js.buffer.ArrayBuffer>()
                                                val bytes = Int8Array(buf).toByteArray()
                                                val txt = bytes.decodeToString()
                                                val isPrintableAscii = txt.isNotBlank() &&
                                                    txt.all { it in '\u0020'..'\u007E' || it == '\n' || it == '\r' || it == '\t' }
                                                val chain = if (txt.contains("-----BEGIN") || isPrintableAscii) {
                                                    try {
                                                        parseX509CertChainFromInput(txt)
                                                    } catch (e: CancellationException) {
                                                        throw e
                                                    } catch (e: Error) {
                                                        throw e
                                                    } catch (_: Exception) {
                                                        parseX509CertChainFromInput(ByteString(bytes).toHex())
                                                    }
                                                } else {
                                                    parseX509CertChainFromInput(ByteString(bytes).toHex())
                                                }
                                                val skiBytes = chain.certificates.firstOrNull()?.subjectKeyIdentifier
                                                    ?.takeIf { it.size in 1..MAX_ISSUER_IDENTIFIER_AKI_BYTES }
                                                    ?: throw IllegalArgumentException("Certificate has no valid SubjectKeyIdentifier")
                                                addWireAki(skiBytes.toHex().lowercase(), skiBytes.toBase64Url())
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Error) {
                                                throw e
                                            } catch (e: Throwable) {
                                                onChangeError(e.message ?: "Invalid cert file")
                                            }
                                        }
                                        r.asDynamic().onerror = {
                                            onChangeError("Failed to read selected certificate file")
                                        }
                                        r.readAsArrayBuffer(f)
                                    }
                                }
                                ev.target.asDynamic().value = ""
                            }
                        }
                    }
                }
            }

            if (!errorText.isNullOrBlank()) {
                span {
                    css { fontSize = 10.px; color = Color("#fca5a5") }
                    +errorText
                }
            }
            span {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +helpText
            }
        }
    }
}

/**
 * Renders credential revocation / status-list reference details (plain text URI, no clickable links)
 * alongside optional live verification verdict, refresh controls, and revocation aggregation prefetch.
 */
internal fun ChildrenBuilder.renderRevocationStatusSection(
    revocationStatus: RevocationStatus,
    liveState: LiveRevocationCheckState? = null,
    onRefresh: ((bypassCache: Boolean) -> Unit)? = null,
    onPrefetchAggregation: ((uri: String) -> Unit)? = null,
) {
    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 8.px
            padding = 8.px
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
                css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400) }
                    +"Revocation / Status"
                }
                if (liveState != null) {
                    val liveRes = liveState.result
                    when {
                        liveState.isLoading -> badgeChip("CHECKING...", "#1e3a8a", "#93c5fd")
                        liveRes != null -> {
                            val (bg, fg, label) = when (liveRes.state) {
                                RevocationCheckState.VALID -> Triple(
                                    if (liveRes.isTrusted) "#064e3b" else "#451a03",
                                    if (liveRes.isTrusted) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400,
                                    if (liveRes.isTrusted) "VALID" else "VALID (Advisory)",
                                )
                                RevocationCheckState.INVALID -> Triple(
                                    if (liveRes.isTrusted) "#7f1d1d" else "#78350f",
                                    if (liveRes.isTrusted) "#fecaca" else VerifierColors.AMBER_400,
                                    if (liveRes.isTrusted) "REVOKED" else "REVOKED (Advisory)",
                                )
                                RevocationCheckState.SUSPENDED -> Triple(
                                    "#78350f",
                                    VerifierColors.AMBER_400,
                                    if (liveRes.isTrusted) "SUSPENDED" else "SUSPENDED (Advisory)",
                                )
                                RevocationCheckState.UNKNOWN -> Triple(
                                    VerifierColors.SLATE_800,
                                    VerifierColors.AMBER_400,
                                    "UNKNOWN",
                                )
                            }
                            badgeChip(label, bg, fg)
                            when {
                                liveRes.isTrusted -> badgeChip("Signature Trusted", "#064e3b", VerifierColors.EMERALD_400)
                                liveRes.state != RevocationCheckState.UNKNOWN ->
                                    badgeChip("Advisory • Issuer Not Trusted", "#451a03", VerifierColors.AMBER_400)
                                else -> badgeChip("Unverified", VerifierColors.SLATE_800, VerifierColors.SLATE_400)
                            }
                        }
                        liveState.errorMessage != null -> badgeChip("CHECK ERROR", "#7f1d1d", "#fecaca")
                    }
                }
            }
            if (onRefresh != null) {
                val busy = liveState?.isLoading == true
                div {
                    css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                    button {
                        disabled = busy
                        css {
                            padding = Padding(2.px, 8.px)
                            borderRadius = 5.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(if (busy) VerifierColors.SLATE_400 else VerifierColors.SKY_400)
                            fontSize = 10.px
                            cursor = if (busy) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = { onRefresh(false) }
                        +"Refresh"
                    }
                    button {
                        disabled = busy
                        css {
                            padding = Padding(2.px, 8.px)
                            borderRadius = 5.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(if (busy) VerifierColors.SLATE_400 else VerifierColors.AMBER_400)
                            fontSize = 10.px
                            cursor = if (busy) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = { onRefresh(true) }
                        +"Bypass Cache"
                    }
                }
            }
        }
        when (revocationStatus) {
            is RevocationStatus.StatusList -> {
                span {
                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                    +"Token Status List • idx=${revocationStatus.idx} • uri=${revocationStatus.uri}"
                }
                revocationStatus.certificate?.let { cert ->
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Embedded status signing certificate: ${cert.subject.commonName ?: cert.subject.name}"
                    }
                }
            }
            is RevocationStatus.IdentifierList -> {
                span {
                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                    +"ISO Identifier List • id=${revocationStatus.id.toHex()} • uri=${revocationStatus.uri}"
                }
                revocationStatus.certificate?.let { cert ->
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Embedded status signing certificate: ${cert.subject.commonName ?: cert.subject.name}"
                    }
                }
            }
            is RevocationStatus.Combined -> {
                span {
                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                    +"Token Status List • idx=${revocationStatus.statusList.idx} • uri=${revocationStatus.statusList.uri}"
                }
                revocationStatus.statusList.certificate?.let { cert ->
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Embedded status signing certificate: ${cert.subject.commonName ?: cert.subject.name}"
                    }
                }
                span {
                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                    +"ISO Identifier List • id=${revocationStatus.identifierList.id.toHex()} • uri=${revocationStatus.identifierList.uri}"
                }
                revocationStatus.identifierList.certificate?.let { cert ->
                    span {
                        css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                        +"Embedded identifier list signing certificate: ${cert.subject.commonName ?: cert.subject.name}"
                    }
                }
            }
            is RevocationStatus.Unknown -> {
                span {
                    css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                    +"Unrecognized revocation status structure present in credential."
                }
            }
        }
        if (liveState == null) {
            span {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +"Live revocation status check runs once credential verification succeeds."
            }
        } else {
            liveState.checkedAt?.let { checkedAt ->
                span {
                    css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                    +"Checked: ${formatInstant(checkedAt)}"
                }
            }
            val displayError = liveState.errorMessage ?: liveState.result?.error?.let { it.message ?: it.toString() }
            if (!displayError.isNullOrBlank()) {
                span {
                    css { fontSize = 10.px; color = Color("#fca5a5"); wordBreak = WordBreak.breakAll }
                    +"Revocation check detail: $displayError"
                }
            }
            val aggUri = liveState.result?.aggregationUri ?: liveState.issuerAggregationUri
            if (!aggUri.isNullOrBlank()) {
                div {
                    css {
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 6.px
                        borderTop = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        paddingTop = 4.px
                    }
                    span {
                        css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); wordBreak = WordBreak.breakAll }
                        +"Aggregation URI: $aggUri"
                    }
                    if (onPrefetchAggregation != null) {
                        val prefetchBusy = liveState.aggregationPrefetching
                        button {
                            disabled = prefetchBusy
                            css {
                                padding = Padding(2.px, 8.px)
                                borderRadius = 5.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(if (prefetchBusy) VerifierColors.SLATE_400 else VerifierColors.EMERALD_400)
                                fontSize = 10.px
                                cursor = if (prefetchBusy) Cursor.notAllowed else Cursor.pointer
                            }
                            onClick = { onPrefetchAggregation(aggUri) }
                            +if (prefetchBusy) "Prefetching..." else "Prefetch Aggregated Lists"
                        }
                    }
                }
            }
            liveState.aggregationResult?.let { aggRes ->
                val msg = if (aggRes.error != null) {
                    "Aggregation prefetch error: ${aggRes.error!!.message ?: aggRes.error}"
                } else {
                    val failSuffix = if (aggRes.failedUris.isEmpty()) {
                        ""
                    } else {
                        " (${aggRes.failedUris.size} failed)"
                    }
                    "Prefetched ${aggRes.fetchedUris.size}/${aggRes.listUris.size} list(s)$failSuffix"
                }
                span {
                    css {
                        fontSize = 10.px
                        color = Color(
                            if (aggRes.error != null || aggRes.failedUris.isNotEmpty()) {
                                VerifierColors.AMBER_400
                            } else {
                                VerifierColors.EMERALD_400
                            }
                        )
                        wordBreak = WordBreak.breakAll
                    }
                    +msg
                }
            }
        }
    }
}

internal fun ChildrenBuilder.renderOrderMoveButton(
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

internal fun <T> List<T>.swapped(indexA: Int, indexB: Int): List<T> {
    val copy = toMutableList()
    val tmp = copy[indexA]
    copy[indexA] = copy[indexB]
    copy[indexB] = tmp
    return copy
}

private fun revocationArtifactHttpBadge(artifact: RevocationFetchedArtifact): Triple<String, String, String>? {
    if (artifact.kind == RevocationArtifactKind.EMBEDDED_CERTIFICATE) {
        return null
    }
    return when {
        artifact.wasNotModified -> Triple("HTTP 304 (Cached)", "#1e3a8a", "#93c5fd")
        artifact.statusCode in 200..299 -> Triple("HTTP ${artifact.statusCode}", "#064e3b", VerifierColors.EMERALD_400)
        else -> Triple("HTTP ${artifact.statusCode}", "#7f1d1d", "#fecaca")
    }
}

private fun ChildrenBuilder.renderUncapturedRevocationNotices(
    notices: List<RevocationMissingUriNotice>,
    keyPrefix: String,
) {
    notices.forEachIndexed { idx, notice ->
        div {
            key = "$keyPrefix-$idx-${notice.uri}"
            css {
                background = Color(VerifierColors.SLATE_950)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                borderRadius = 8.px
                padding = 10.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 4.px
            }
            div {
                css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); wordBreak = WordBreak.breakAll }
                +"Revocation URI: ${notice.uri}"
            }
            div {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +"Referenced by: ${notice.referencedBy.joinToString(", ")}"
            }
            div {
                css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                +notice.reason
            }
        }
    }
}

/**
 * Renders decoded CBOR / JWT / JSON diagnostics and signer certificate links for revocation
 * artifacts inside Raw CBOR / CDN and OpenID4VP Raw Response & Artifacts views.
 */
internal fun ChildrenBuilder.renderRevocationArtifactsDiagnosticSection(
    collection: RevocationDisplayCollection,
    onOpenX509Inspector: (pem: String) -> Unit,
) {
    if (collection.items.isEmpty() && collection.uncapturedUris.isEmpty()) return

    h4 {
        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
        +"Revocation Artifacts Decoded (${collection.items.size})"
    }

    collection.items.forEachIndexed { idx, item ->
        val artifact = item.artifact
        val diag = decodeRevocationArtifactDiagnostic(artifact)
        div {
            key = "rev-diag-$idx-${artifact.uri}"
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 10.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 8.px
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 6.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                    badgeChip(artifact.kind.displayLabel, "#1e3a8a", "#93c5fd")
                    revocationArtifactHttpBadge(artifact)?.let { (label, bg, fg) ->
                        badgeChip(label, bg, fg)
                    }
                    badgeChip("${artifact.totalByteCount} bytes", VerifierColors.SLATE_900, VerifierColors.SLATE_300)
                }
                span {
                    css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                    +"Fetched: ${formatInstant(artifact.fetchedAt)}"
                }
            }
            div {
                css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SKY_400); wordBreak = WordBreak.breakAll }
                +artifact.uri
            }
            div {
                css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                +"Referenced by: ${item.referencedBy.joinToString(", ")}"
            }
            val httpMeta = buildList {
                artifact.responseContentType?.let { add("Content-Type: $it") }
                artifact.etag?.let { add("ETag: $it") }
                artifact.lastModified?.let { add("Last-Modified: $it") }
            }
            if (httpMeta.isNotEmpty()) {
                div {
                    css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400); wordBreak = WordBreak.breakAll }
                    +httpMeta.joinToString(" • ")
                }
            }
            if (diag.summaryLines.isNotEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 6.px
                        padding = Padding(6.px, 8.px)
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 2.px
                        fontSize = 11.px
                        fontFamily = FontFamily.monospace
                        color = Color(VerifierColors.SLATE_300)
                        wordBreak = WordBreak.breakAll
                    }
                    diag.summaryLines.forEachIndexed { sIdx, line ->
                        div {
                            key = "sum-$sIdx"
                            +line
                        }
                    }
                }
            }
            diag.warningMessage?.let { msg ->
                div {
                    css {
                        background = Color("#451a03")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                        borderRadius = 6.px
                        padding = Padding(6.px, 8.px)
                        fontSize = 11.px
                        color = Color("#fde68a")
                        wordBreak = WordBreak.breakAll
                    }
                    +msg
                }
            }
            if (diag.diagnosticText.isNotEmpty()) {
                if (diag.isCborDiagnostic) {
                    CborDiagnosticViewer {
                        diagText = diag.diagnosticText
                        byteCount = diag.cborByteCount
                        maxHeight = 260.px
                    }
                } else {
                    pre {
                        css {
                            background = Color(VerifierColors.SLATE_950)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                            borderRadius = 8.px
                            padding = 10.px
                            fontFamily = FontFamily.monospace
                            fontSize = 11.px
                            color = Color(VerifierColors.SLATE_100)
                            wordBreak = WordBreak.breakAll
                            whiteSpace = WhiteSpace.preWrap
                            maxHeight = 260.px
                            overflowY = Auto.auto
                        }
                        +diag.diagnosticText
                    }
                }
            }
            diag.signerCertChain?.let { chain ->
                val chainTitle = if (artifact.kind == RevocationArtifactKind.EMBEDDED_CERTIFICATE) {
                    "Embedded Status Signing Certificate"
                } else {
                    "Revocation Token Signer Certificate Chain"
                }
                renderCertChainSection(
                    title = chainTitle,
                    certChain = chain,
                    checkTime = artifact.fetchedAt,
                    onOpenX509Inspector = onOpenX509Inspector,
                )
            }
        }
    }

    renderUncapturedRevocationNotices(collection.uncapturedUris, "rev-diag-missing")
}

/**
 * Renders raw hex / compact JWT / JSON wire artifacts, HTTP headers, copy actions, and `/cbor#`,
 * `/sdjwt#`, or `/x509#` inspector shortcuts for captured revocation artifacts.
 */
internal fun ChildrenBuilder.renderRevocationArtifactsRawSection(
    collection: RevocationDisplayCollection,
    copiedKey: String?,
    onCopy: (keyId: String, value: String) -> Unit,
    onOpenInspector: (pathWithHash: String) -> Unit,
    onOpenX509Inspector: (pem: String) -> Unit,
) {
    if (collection.items.isEmpty() && collection.uncapturedUris.isEmpty()) return

    h4 {
        css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
        +"Revocation Raw Artifacts (${collection.items.size})"
    }

    collection.items.forEachIndexed { idx, item ->
        val artifact = item.artifact
        val keyId = "rev-raw-$idx-${artifact.uri}"
        val (previewText, displayTruncated) = buildRawArtifactDisplayText(artifact)
        val diag = decodeRevocationArtifactDiagnostic(artifact)
        val fullCopyText = extractRawArtifactText(artifact)
        val isCwtArtifact = artifact.kind == RevocationArtifactKind.STATUS_LIST_CWT ||
            artifact.kind == RevocationArtifactKind.IDENTIFIER_LIST_CWT
        val isJwtArtifact = (artifact.kind == RevocationArtifactKind.STATUS_LIST_JWT ||
            artifact.kind == RevocationArtifactKind.UNKNOWN) &&
            isCompactJwsToken(fullCopyText)
        val tooLargeForHashCbor = isCwtArtifact &&
            artifact.bodyBytes.isNotEmpty() &&
            (artifact.bodyTruncated || artifact.bodyBytes.size > MAX_REVOCATION_HASH_LINK_BYTES)
        val tooLargeForHashJwt = isJwtArtifact &&
            artifact.bodyBytes.isNotEmpty() &&
            (artifact.bodyTruncated || fullCopyText.length > MAX_REVOCATION_HASH_LINK_BYTES)
        val canOpenCbor = !artifact.bodyTruncated &&
            artifact.bodyBytes.isNotEmpty() &&
            artifact.bodyBytes.size <= MAX_REVOCATION_HASH_LINK_BYTES &&
            isCwtArtifact
        val canOpenJwt = !artifact.bodyTruncated &&
            artifact.bodyBytes.isNotEmpty() &&
            fullCopyText.length <= MAX_REVOCATION_HASH_LINK_BYTES &&
            isJwtArtifact

        div {
            key = keyId
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 10.px
                padding = 12.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 8.px
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                    span {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +artifact.kind.displayLabel
                    }
                    revocationArtifactHttpBadge(artifact)?.let { (label, bg, fg) ->
                        badgeChip(label, bg, fg)
                    }
                    badgeChip("${artifact.totalByteCount} bytes", VerifierColors.SLATE_900, VerifierColors.SLATE_300)
                }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 6.px; flexWrap = FlexWrap.wrap }
                    if (canOpenCbor) {
                        button {
                            css {
                                padding = Padding(4.px, 10.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_900)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { onOpenInspector("/cbor#${artifact.bodyBytes.toHex()}") }
                            +"Open in CBOR Decoder ↗"
                        }
                    }
                    if (canOpenJwt) {
                        button {
                            css {
                                padding = Padding(4.px, 10.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_900)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { onOpenInspector("/sdjwt#$fullCopyText") }
                            +"Open in JWT / SD-JWT Inspector ↗"
                        }
                    }
                    val inspectCert = artifact.embeddedCert ?: diag.signerCertChain?.certificates?.firstOrNull()
                    if (inspectCert != null) {
                        button {
                            css {
                                padding = Padding(4.px, 10.px)
                                borderRadius = 6.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_900)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { onOpenX509Inspector(inspectCert.toPem()) }
                            +if (artifact.embeddedCert != null) "Inspect /x509" else "Inspect Signer /x509"
                        }
                    }
                    if (tooLargeForHashCbor || tooLargeForHashJwt) {
                        span {
                            css { fontSize = 10.px; color = Color(VerifierColors.SLATE_400) }
                            +"Too large for URL hash inspector (> 64 KiB) — use Copy"
                        }
                    }
                    if (fullCopyText.isNotEmpty()) {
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
                            onClick = { onCopy(keyId, fullCopyText) }
                            +if (copiedKey == keyId) "Copied!" else "Copy"
                        }
                    }
                }
            }
            div {
                css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_300); wordBreak = WordBreak.breakAll }
                +"URI: ${artifact.uri}"
            }
            val metaParts = buildList {
                add("Referenced by: ${item.referencedBy.joinToString(", ")}")
                artifact.responseContentType?.let { add("Content-Type: $it") }
                artifact.etag?.let { add("ETag: $it") }
                artifact.lastModified?.let { add("Last-Modified: $it") }
            }
            div {
                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400); wordBreak = WordBreak.breakAll }
                +metaParts.joinToString(" • ")
            }
            if (artifact.bodyTruncated || displayTruncated) {
                div {
                    css { fontSize = 10.px; color = Color(VerifierColors.AMBER_400) }
                    +"Large payload truncated for inline preview (${artifact.totalByteCount} bytes total)."
                }
            }
            if (previewText.isNotEmpty()) {
                pre {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 8.px
                        padding = 10.px
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                        color = Color(VerifierColors.SLATE_100)
                        wordBreak = WordBreak.breakAll
                        whiteSpace = WhiteSpace.preWrap
                        maxHeight = 160.px
                        overflowY = Auto.auto
                    }
                    +previewText
                }
            } else {
                div {
                    css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                    +if (artifact.wasNotModified) {
                        "HTTP 304 Not Modified without captured body. Click 'Bypass Cache' in Revocation / Status to fetch live wire bytes."
                    } else {
                        "Empty wire payload (HTTP ${artifact.statusCode})."
                    }
                }
            }
        }
    }

    renderUncapturedRevocationNotices(collection.uncapturedUris, "rev-raw-missing")
}
