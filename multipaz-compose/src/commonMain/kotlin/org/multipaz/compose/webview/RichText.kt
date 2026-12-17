package org.multipaz.compose.webview

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import kotlinx.io.bytestring.ByteString

/**
 * Displays rich text either as markdown (see [MarkdownText]) or html snippet
 * (see [HtmlSnippetText]) automatically detecting the formatting.
 *
 * The height of this composable is determined by the amount of the content that it displays.
 *
 * @param content the rich text content to render, auto-detected as XHTML or Markdown.
 * @param modifier a [Modifier] for layout and styling.
 * @param color the text color applied to the document body.
 * @param primaryColor the text color applied to heading elements (`h1` through `h6`).
 * @param linkColor the text color applied to hyperlinks (`a`).
 * @param backgroundColor the background color applied to the document body.
 * @param assets optional map of asset names to binary data available when rendering the content.
 * @param appInfo optional map of keys to values injected into elements with an `appinfo` attribute.
 */
@Composable
fun RichText(
    content: String,
    modifier: Modifier = Modifier,
    color: Color = MaterialTheme.colorScheme.onSurface,
    primaryColor: Color = MaterialTheme.colorScheme.primary,
    linkColor: Color = MaterialTheme.colorScheme.secondary,
    backgroundColor: Color = MaterialTheme.colorScheme.surface,
    assets: Map<String, ByteString> = mapOf(),
    appInfo: Map<String, String> = mapOf()
) {
    if (isHtml(content)) {
        HtmlSnippetText(
            content = content,
            modifier = modifier,
            color = color,
            primaryColor = primaryColor,
            linkColor = linkColor,
            backgroundColor = backgroundColor,
            assets = assets,
            appInfo = appInfo
        )
    } else {
        MarkdownText(
            content = content,
            modifier = modifier,
            color = color,
            primaryColor = primaryColor,
            linkColor = linkColor,
            backgroundColor = backgroundColor,
            assets = assets,
            appInfo = appInfo
        )
    }
}

private fun isHtml(text: String): Boolean {
    var i = 0
    while (i < text.length && text[i].isWhitespace()) {
        i++
    }
    return i < text.length && text[i] == '<';
}