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
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import org.jetbrains.compose.resources.pluralStringResource
import org.multipaz.compose.items.SegmentedItemContainer
import org.multipaz.compose.items.SegmentedItemList
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.json_viewer_json_size
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.parseToJsonElementBounded

private enum class JsonTokenType {
    PLAIN,
    KEY,
    STRING,
    NUMBER,
    BOOL,
    PUNCTUATION,
    COMMENT,
}

private data class JsonToken(val text: String, val type: JsonTokenType)

@OptIn(ExperimentalSerializationApi::class)
private val prettyJsonFormat = Json {
    prettyPrint = true
    prettyPrintIndent = "  "
}

internal fun formatNumberWithCommas(number: Int): String {
    val raw = number.toString()
    val isNegative = raw.startsWith('-')
    val digits = if (isNegative) raw.substring(1) else raw
    if (digits.length <= 3) return raw
    val sb = StringBuilder(raw.length + digits.length / 3)
    if (isNegative) sb.append('-')
    val firstGroupLen = digits.length % 3
    var index = if (firstGroupLen == 0) 3 else firstGroupLen
    sb.append(digits, 0, index)
    while (index < digits.length) {
        sb.append(',')
        sb.append(digits, index, index + 3)
        index += 3
    }
    return sb.toString()
}

private fun tokenizeJson(jsonText: String): List<JsonToken> {
    val tokens = mutableListOf<JsonToken>()
    var i = 0
    val len = jsonText.length

    while (i < len) {
        val ch = jsonText[i]

        // Single-line comment: //
        if (ch == '/' && i + 1 < len && jsonText[i + 1] == '/') {
            val start = i
            while (i < len && jsonText[i] != '\n') i++
            tokens.add(JsonToken(jsonText.substring(start, i), JsonTokenType.COMMENT))
            continue
        }

        // Multi-line comment: /* ... */
        if (ch == '/' && i + 1 < len && jsonText[i + 1] == '*') {
            val start = i
            i += 2
            while (i + 1 < len && !(jsonText[i] == '*' && jsonText[i + 1] == '/')) i++
            if (i + 1 < len) i += 2 else i = len
            tokens.add(JsonToken(jsonText.substring(start, i), JsonTokenType.COMMENT))
            continue
        }

        // String or object key
        if (ch == '"') {
            val start = i
            i++
            while (i < len) {
                if (jsonText[i] == '\\' && i + 1 < len) {
                    i += 2
                } else if (jsonText[i] == '"') {
                    i++
                    break
                } else {
                    i++
                }
            }
            val str = jsonText.substring(start, i)
            var peek = i
            while (peek < len && jsonText[peek].isWhitespace()) {
                peek++
            }
            val isKey = peek < len && jsonText[peek] == ':'
            tokens.add(JsonToken(str, if (isKey) JsonTokenType.KEY else JsonTokenType.STRING))
            continue
        }

        // Number: -?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?
        if (ch.isDigit() || (ch == '-' && i + 1 < len && jsonText[i + 1].isDigit())) {
            val start = i
            if (ch == '-') i++
            while (i < len && (jsonText[i].isDigit() || jsonText[i] == '.')) {
                i++
            }
            if (i < len && (jsonText[i] == 'e' || jsonText[i] == 'E')) {
                i++
                if (i < len && (jsonText[i] == '+' || jsonText[i] == '-')) {
                    i++
                }
                while (i < len && jsonText[i].isDigit()) {
                    i++
                }
            }
            tokens.add(JsonToken(jsonText.substring(start, i), JsonTokenType.NUMBER))
            continue
        }

        // Keyword literals: true, false, null
        if (ch.isLetter()) {
            val start = i
            while (i < len && jsonText[i].isLetter()) i++
            val word = jsonText.substring(start, i)
            if (word == "true" || word == "false" || word == "null") {
                tokens.add(JsonToken(word, JsonTokenType.BOOL))
            } else {
                tokens.add(JsonToken(word, JsonTokenType.PLAIN))
            }
            continue
        }

        // Punctuation
        if (ch in "{}[],:") {
            tokens.add(JsonToken(ch.toString(), JsonTokenType.PUNCTUATION))
            i++
            continue
        }

        // Whitespace and newline
        val start = i
        while (i < len) {
            val c = jsonText[i]
            if (c == '"' || c == '/' || c.isDigit() ||
                (c == '-' && i + 1 < len && jsonText[i + 1].isDigit()) ||
                c.isLetter() || c in "{}[],:"
            ) {
                break
            }
            i++
        }
        if (i > start) {
            tokens.add(JsonToken(jsonText.substring(start, i), JsonTokenType.PLAIN))
        } else {
            tokens.add(JsonToken(jsonText[i].toString(), JsonTokenType.PLAIN))
            i++
        }
    }

    // Merge adjacent tokens of the same type without crossing newlines in O(n) time
    val merged = mutableListOf<JsonToken>()
    var pendingType: JsonTokenType? = null
    val pendingText = StringBuilder()

    fun flushPending() {
        val type = pendingType ?: return
        merged.add(JsonToken(pendingText.toString(), type))
        pendingText.clear()
        pendingType = null
    }

    for (t in tokens) {
        val endsWithNewline = pendingText.isNotEmpty() && pendingText[pendingText.length - 1] == '\n'
        if (pendingType == t.type && !endsWithNewline && t.text != "\n") {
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
 * Formats [jsonString] with 2-space indentation, or returns [jsonString] unchanged if it cannot be
 * parsed or exceeds [DEFAULT_MAX_JSON_DEPTH].
 *
 * @param jsonString the raw JSON string to format.
 * @return the pretty-printed JSON string, or [jsonString] on parse/depth errors.
 */
fun prettyPrintJson(jsonString: String): String {
    return try {
        val element = Json.parseToJsonElementBounded(jsonString, maxDepth = DEFAULT_MAX_JSON_DEPTH)
        prettyJsonFormat.encodeToString(JsonElement.serializer(), element)
    } catch (_: Exception) {
        jsonString
    }
}

/**
 * Formats [jsonElement] with 2-space indentation.
 *
 * @param jsonElement the [JsonElement] to format.
 * @return the pretty-printed JSON string.
 */
fun prettyPrintJson(jsonElement: JsonElement): String =
    prettyJsonFormat.encodeToString(JsonElement.serializer(), jsonElement)

/**
 * Formats [jsonText] as a syntax-highlighted [AnnotatedString].
 *
 * @param jsonText the JSON text to highlight (typically pretty-printed via [prettyPrintJson]).
 * @param isDarkTheme whether to use the dark-theme color palette instead of light-theme colors.
 * @return an [AnnotatedString] styled with monospace font and token colors.
 */
fun formatJsonAnnotatedString(jsonText: String, isDarkTheme: Boolean): AnnotatedString {
    val tokens = tokenizeJson(jsonText)
    return buildAnnotatedString {
        for (token in tokens) {
            val color = if (isDarkTheme) {
                when (token.type) {
                    JsonTokenType.KEY -> Color(0xFF38BDF8)
                    JsonTokenType.STRING -> Color(0xFF4ADE80)
                    JsonTokenType.NUMBER -> Color(0xFFA855F7)
                    JsonTokenType.BOOL -> Color(0xFFF43F5E)
                    JsonTokenType.PUNCTUATION -> Color(0xFF94A3B8)
                    JsonTokenType.COMMENT -> Color(0xFF64748B)
                    JsonTokenType.PLAIN -> Color(0xFFE2E8F0)
                }
            } else {
                when (token.type) {
                    JsonTokenType.KEY -> Color(0xFF0369A1)
                    JsonTokenType.STRING -> Color(0xFF15803D)
                    JsonTokenType.NUMBER -> Color(0xFF6D28D9)
                    JsonTokenType.BOOL -> Color(0xFFBE123C)
                    JsonTokenType.PUNCTUATION -> Color(0xFF475569)
                    JsonTokenType.COMMENT -> Color(0xFF64748B)
                    JsonTokenType.PLAIN -> Color(0xFF0F172A)
                }
            }
            val fontStyle = if (token.type == JsonTokenType.COMMENT) FontStyle.Italic else FontStyle.Normal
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

@Composable
internal fun JsonCodeBox(
    jsonText: String,
    modifier: Modifier = Modifier,
) {
    val surfaceColor = MaterialTheme.colorScheme.surface
    val isDarkTheme = surfaceColor.luminance() < 0.5f
    val annotatedString = remember(jsonText, isDarkTheme) {
        formatJsonAnnotatedString(jsonText, isDarkTheme)
    }
    val horizontalScrollState = rememberScrollState()

    SegmentedItemList(modifier = modifier) {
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

/**
 * Embedded viewer that pretty-prints and syntax-highlights [jsonString] inside a
 * horizontally scrollable, selectable segmented container.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param jsonString the raw JSON string to display.
 * @param modifier a [Modifier].
 * @param showSize whether to show the UTF-8 payload byte size header above the container.
 */
@Composable
fun JsonViewer(
    jsonString: String,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
) {
    val prettyJsonText = remember(jsonString) {
        prettyPrintJson(jsonString)
    }
    val byteCount = remember(jsonString, showSize) {
        if (showSize) jsonString.encodeToByteArray().size else 0
    }
    JsonViewerContent(
        prettyJsonText = prettyJsonText,
        byteCount = byteCount,
        modifier = modifier,
        showSize = showSize,
    )
}

/**
 * Embedded viewer that pretty-prints and syntax-highlights [jsonElement] inside a
 * horizontally scrollable, selectable segmented container.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param jsonElement the [JsonElement] to display.
 * @param modifier a [Modifier].
 * @param showSize whether to show the compact UTF-8 payload byte size header above the container.
 */
@Composable
fun JsonViewer(
    jsonElement: JsonElement,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
) {
    val prettyJsonText = remember(jsonElement) {
        prettyPrintJson(jsonElement)
    }
    val byteCount = remember(jsonElement, showSize) {
        if (showSize) Json.encodeToString(JsonElement.serializer(), jsonElement).encodeToByteArray().size else 0
    }
    JsonViewerContent(
        prettyJsonText = prettyJsonText,
        byteCount = byteCount,
        modifier = modifier,
        showSize = showSize,
    )
}

@Composable
private fun JsonViewerContent(
    prettyJsonText: String,
    byteCount: Int,
    modifier: Modifier,
    showSize: Boolean,
) {
    Column(
        modifier = modifier.fillMaxWidth()
    ) {
        if (showSize) {
            val formattedSize = remember(byteCount) { formatNumberWithCommas(byteCount) }
            Text(
                text = pluralStringResource(
                    Res.plurals.json_viewer_json_size,
                    byteCount,
                    formattedSize,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 8.dp),
            )
        }
        JsonCodeBox(jsonText = prettyJsonText)
    }
}
