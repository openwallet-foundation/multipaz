package org.multipaz.compose.viewers

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.io.bytestring.ByteString
import org.jetbrains.compose.resources.pluralStringResource
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.compose.items.SegmentedItemContainer
import org.multipaz.compose.items.SegmentedItemList
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.cbor_viewer_cbor_size
import org.multipaz.util.toHex

private enum class CborTokenType {
    PLAIN,
    STRING,
    HEX_STRING,
    EMBEDDED,
    TAG,
    BOOL,
    NUMBER,
    PUNCTUATION,
    COMMENT,
}

private data class CborToken(val text: String, val type: CborTokenType)

private fun tokenizeCborDiagnostics(diagText: String): List<CborToken> {
    val tokens = mutableListOf<CborToken>()
    var i = 0
    val len = diagText.length

    while (i < len) {
        val ch = diagText[i]

        // Triple-single-quoted string: '''...''' or cert'''...'''
        if (ch == '\'' && i + 2 < len && diagText[i + 1] == '\'' && diagText[i + 2] == '\'') {
            val start = i
            i += 3
            while (i + 2 < len &&
                !(diagText[i] == '\'' && diagText[i + 1] == '\'' && diagText[i + 2] == '\'')
            ) {
                i++
            }
            if (i + 2 < len) i += 3 else i = len
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.STRING))
            continue
        }

        // Triple-double-quoted string: """..."""
        if (ch == '"' && i + 2 < len && diagText[i + 1] == '"' && diagText[i + 2] == '"') {
            val start = i
            i += 3
            while (i + 2 < len && !(diagText[i] == '"' && diagText[i + 1] == '"' && diagText[i + 2] == '"')) {
                i++
            }
            if (i + 2 < len) i += 3 else i = len
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.STRING))
            continue
        }

        // Single-line Comment: // or #
        if (ch == '#' || (ch == '/' && i + 1 < len && diagText[i + 1] == '/')) {
            val start = i
            while (i < len && diagText[i] != '\n') i++
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.COMMENT))
            continue
        }

        // Multi-line Comment: /* ... */
        if (ch == '/' && i + 1 < len && diagText[i + 1] == '*') {
            val start = i
            i += 2
            while (i + 1 < len && !(diagText[i] == '*' && diagText[i + 1] == '/')) i++
            if (i + 1 < len) i += 2 else i = len
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.COMMENT))
            continue
        }

        // Hex/base64 byte string: h'...', b'...', or b64'...'
        if (((ch == 'h' || ch == 'b') && i + 1 < len && diagText[i + 1] == '\'') ||
            diagText.startsWith("b64'", startIndex = i)
        ) {
            val start = i
            i += if (ch == 'b' && diagText.startsWith("b64'", startIndex = i)) 4 else 2
            while (i < len && diagText[i] != '\'' && diagText[i] != '\n') i++
            if (i < len && diagText[i] == '\'') i++
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.HEX_STRING))
            continue
        }

        // Single-quoted byte string: '...'
        if (ch == '\'') {
            val start = i
            i++
            while (i < len && diagText[i] != '\'' && diagText[i] != '\n') {
                if (diagText[i] == '\\' && i + 1 < len) i += 2 else i++
            }
            if (i < len && diagText[i] == '\'') i++
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.STRING))
            continue
        }

        // Double-quoted text string: "..."
        if (ch == '"') {
            val start = i
            i++
            while (i < len && diagText[i] != '\n') {
                if (diagText[i] == '\\' && i + 1 < len) {
                    i += 2
                } else if (diagText[i] == '"') {
                    i++
                    break
                } else {
                    i++
                }
            }
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.STRING))
            continue
        }

        // Embedded CBOR: << or >>
        if (i + 1 < len && ((ch == '<' && diagText[i + 1] == '<') || (ch == '>' && diagText[i + 1] == '>'))) {
            tokens.add(CborToken(diagText.substring(i, i + 2), CborTokenType.EMBEDDED))
            i += 2
            continue
        }

        // Tag: e.g. 18( or 24( or 24_0(
        if (ch.isDigit()) {
            var j = i
            while (j < len && (diagText[j].isDigit() ||
                    (diagText[j] == '_' && j + 1 < len && diagText[j + 1].isDigit()))
            ) {
                j++
            }
            if (j < len && diagText[j] == '(') {
                tokens.add(CborToken(diagText.substring(i, j + 1), CborTokenType.TAG))
                i = j + 1
                continue
            }
        }

        // Identifiers & Keywords (e.g. cert, dt, ip, true, false, null)
        if (ch.isLetter() || ch == '_' || ch == '$') {
            val start = i
            while (i < len &&
                (diagText[i].isLetterOrDigit() || diagText[i] == '_' || diagText[i] == '-' || diagText[i] == '$')
            ) {
                i++
            }
            val word = diagText.substring(start, i)
            if (word == "true" || word == "false" || word == "null" || word == "undefined") {
                tokens.add(CborToken(word, CborTokenType.BOOL))
            } else {
                tokens.add(CborToken(word, CborTokenType.PLAIN))
            }
            continue
        }

        // Numbers: -123, 123, 123.45, 1.2e+3, 1.2e-3
        if (ch.isDigit() || (ch == '-' && i + 1 < len && diagText[i + 1].isDigit())) {
            val start = i
            if (ch == '-') i++
            while (i < len && (diagText[i].isDigit() || diagText[i] == '.')) i++
            if (i < len && (diagText[i] == 'e' || diagText[i] == 'E')) {
                i++
                if (i < len && (diagText[i] == '+' || diagText[i] == '-')) i++
                while (i < len && diagText[i].isDigit()) i++
            }
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.NUMBER))
            continue
        }

        // Punctuation
        if (ch in "{}[],:()") {
            tokens.add(CborToken(ch.toString(), CborTokenType.PUNCTUATION))
            i++
            continue
        }

        // Newline
        if (ch == '\n') {
            tokens.add(CborToken("\n", CborTokenType.PLAIN))
            i++
            continue
        }

        // Whitespace and other characters
        val start = i
        while (i < len) {
            val c = diagText[i]
            if (c == '\n' || c == '#' || c == '/' || c == '"' || c == '\'' ||
                c in "{}[](),:" || c.isLetterOrDigit() || c == '_' || c == '$' ||
                (c == '-' && i + 1 < len && diagText[i + 1].isDigit()) ||
                (i + 1 < len && ((c == '<' && diagText[i + 1] == '<') || (c == '>' && diagText[i + 1] == '>')))
            ) {
                break
            }
            i++
        }
        if (i > start) {
            tokens.add(CborToken(diagText.substring(start, i), CborTokenType.PLAIN))
        } else {
            tokens.add(CborToken(diagText[i].toString(), CborTokenType.PLAIN))
            i++
        }
    }

    // Merge adjacent tokens of the same type without crossing newlines or structural markers in O(n) time
    val merged = mutableListOf<CborToken>()
    var pendingType: CborTokenType? = null
    val pendingText = StringBuilder()

    fun flushPending() {
        val type = pendingType ?: return
        merged.add(CborToken(pendingText.toString(), type))
        pendingText.clear()
        pendingType = null
    }

    for (t in tokens) {
        val endsWithNewline = pendingText.isNotEmpty() && pendingText[pendingText.length - 1] == '\n'
        if (pendingType == t.type &&
            !endsWithNewline &&
            t.text != "\n" &&
            t.type != CborTokenType.EMBEDDED &&
            t.type != CborTokenType.TAG
        ) {
            pendingText.append(t.text)
        } else {
            flushPending()
            pendingType = t.type
            pendingText.append(t.text)
        }
    }
    flushPending()

    return merged
}

/**
 * Formats CBOR Concise Diagnostic Notation text [cdnText] as a syntax-highlighted
 * [AnnotatedString].
 *
 * @param cdnText the CBOR Concise Diagnostic Notation string to highlight.
 * @param isDarkTheme whether to use the dark-theme color palette instead of light-theme colors.
 * @return an [AnnotatedString] styled with monospace font and token colors.
 */
fun formatCborAnnotatedString(cdnText: String, isDarkTheme: Boolean): AnnotatedString {
    val tokens = tokenizeCborDiagnostics(cdnText)
    return buildAnnotatedString {
        for (token in tokens) {
            val color = if (isDarkTheme) {
                when (token.type) {
                    CborTokenType.STRING -> Color(0xFF4ADE80)
                    CborTokenType.HEX_STRING -> Color(0xFFFBBF24)
                    CborTokenType.EMBEDDED -> Color(0xFF38BDF8)
                    CborTokenType.TAG -> Color(0xFFC084FC)
                    CborTokenType.BOOL -> Color(0xFFF43F5E)
                    CborTokenType.NUMBER -> Color(0xFFA855F7)
                    CborTokenType.PUNCTUATION -> Color(0xFF94A3B8)
                    CborTokenType.COMMENT -> Color(0xFF64748B)
                    CborTokenType.PLAIN -> Color(0xFFE2E8F0)
                }
            } else {
                when (token.type) {
                    CborTokenType.STRING -> Color(0xFF15803D)
                    CborTokenType.HEX_STRING -> Color(0xFFB45309)
                    CborTokenType.EMBEDDED -> Color(0xFF0369A1)
                    CborTokenType.TAG -> Color(0xFF7E22CE)
                    CborTokenType.BOOL -> Color(0xFFBE123C)
                    CborTokenType.NUMBER -> Color(0xFF6D28D9)
                    CborTokenType.PUNCTUATION -> Color(0xFF475569)
                    CborTokenType.COMMENT -> Color(0xFF64748B)
                    CborTokenType.PLAIN -> Color(0xFF0F172A)
                }
            }
            val fontStyle = if (token.type == CborTokenType.COMMENT) FontStyle.Italic else FontStyle.Normal
            withStyle(
                SpanStyle(
                    color = color,
                    fontStyle = fontStyle,
                    fontFamily = FontFamily.Monospace,
                )
            ) {
                append(token.text)
            }
        }
    }
}

/**
 * Embedded viewer that formats [cborBytes] as Concise Diagnostic Notation (CDN) and displays it
 * with syntax highlighting inside a horizontally scrollable, selectable segmented container.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param cborBytes the encoded CBOR bytes to decode and display.
 * @param modifier a [Modifier].
 * @param showSize whether to show the encoded CBOR byte size header above the container.
 * @param cdnOptions options passed to [Cdn.encode]; defaults to [CdnGeneratorOptions.Pretty].
 */
@Composable
fun CborViewer(
    cborBytes: ByteArray,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
    cdnOptions: CdnGeneratorOptions = CdnGeneratorOptions.Pretty,
) {
    val cborByteString = remember(cborBytes) { ByteString(cborBytes) }
    CborViewer(
        cborBytes = cborByteString,
        modifier = modifier,
        showSize = showSize,
        cdnOptions = cdnOptions,
    )
}

/**
 * Embedded viewer that formats [cborBytes] as Concise Diagnostic Notation (CDN) and displays it
 * with syntax highlighting inside a horizontally scrollable, selectable segmented container.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param cborBytes the encoded CBOR bytes to decode and display.
 * @param modifier a [Modifier].
 * @param showSize whether to show the encoded CBOR byte size header above the container.
 * @param cdnOptions options passed to [Cdn.encode]; defaults to [CdnGeneratorOptions.Pretty].
 */
@Composable
fun CborViewer(
    cborBytes: ByteString,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
    cdnOptions: CdnGeneratorOptions = CdnGeneratorOptions.Pretty,
) {
    val cdnText = remember(cborBytes, cdnOptions) {
        try {
            Cdn.encode(cborBytes, cdnOptions)
        } catch (e: IllegalArgumentException) {
            "Error decoding CBOR into CDN: ${e.message}\n\nHex:\n${cborBytes.toHex()}"
        }
    }
    CborViewerContent(
        cdnText = cdnText,
        byteCount = cborBytes.size,
        modifier = modifier,
        showSize = showSize,
    )
}

/**
 * Embedded viewer that formats [dataItem] as Concise Diagnostic Notation (CDN) and displays it
 * with syntax highlighting inside a horizontally scrollable, selectable segmented container.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param dataItem the [DataItem] to display.
 * @param modifier a [Modifier].
 * @param showSize whether to show the encoded CBOR byte size header above the container.
 * @param cdnOptions options passed to [Cdn.encode]; defaults to [CdnGeneratorOptions.Pretty].
 */
@Composable
fun CborViewer(
    dataItem: DataItem,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
    cdnOptions: CdnGeneratorOptions = CdnGeneratorOptions.Pretty,
) {
    val cdnText = remember(dataItem, cdnOptions) {
        Cdn.encode(dataItem, cdnOptions)
    }
    val byteCount = remember(dataItem, showSize) {
        if (showSize) Cbor.encode(dataItem).size else 0
    }
    CborViewerContent(
        cdnText = cdnText,
        byteCount = byteCount,
        modifier = modifier,
        showSize = showSize,
    )
}

@Composable
private fun CborViewerContent(
    cdnText: String,
    byteCount: Int,
    modifier: Modifier,
    showSize: Boolean,
) {
    val surfaceColor = MaterialTheme.colorScheme.surface
    val isDarkTheme = surfaceColor.luminance() < 0.5f
    val annotatedString = remember(cdnText, isDarkTheme) {
        formatCborAnnotatedString(cdnText, isDarkTheme)
    }
    val horizontalScrollState = rememberScrollState()

    Column(
        modifier = modifier.fillMaxWidth()
    ) {
        if (showSize) {
            val formattedSize = remember(byteCount) { formatNumberWithCommas(byteCount) }
            Text(
                text = pluralStringResource(
                    Res.plurals.cbor_viewer_cbor_size,
                    byteCount,
                    formattedSize,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 8.dp),
            )
        }
        SegmentedItemList {
            SegmentedItemContainer {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(horizontalScrollState)
                ) {
                    SelectionContainer {
                        Text(
                            text = annotatedString,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                            lineHeight = 18.sp,
                        )
                    }
                }
            }
        }
    }
}
