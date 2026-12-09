@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import org.multipaz.crypto.X509CertChain
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import react.ChildrenBuilder
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.span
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
import web.cssom.Padding
import web.cssom.px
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
    val mime = detectImageMime(bytes) ?: return null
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
        parseX509CertChainFromInput(pem).certificates.first().encoded.toByteArray().toBase64Url()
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
