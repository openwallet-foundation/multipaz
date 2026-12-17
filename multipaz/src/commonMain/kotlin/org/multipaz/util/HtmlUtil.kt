package org.multipaz.util

/**
 * Escapes `&`, `<`, and `>` characters in this string as HTML entities (`&amp;`, `&lt;`, `&gt;`).
 *
 * @return the escaped string.
 */
fun String.htmlEscape(): String {
    return replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
}