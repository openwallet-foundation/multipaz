@file:OptIn(ExperimentalJsExport::class)

package org.multipaz.tools

import kotlinx.coroutines.CancellationException
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DiagnosticOption
import org.multipaz.util.fromHex
import kotlin.js.ExperimentalJsExport
import kotlin.js.JsExport

/**
 * Decodes hex-encoded CBOR bytes in [text] and formats them as diagnostic notation, or returns
 * an error message string if decoding fails.
 *
 * @param text hex-encoded CBOR payload.
 * @return pretty-printed CBOR diagnostic string or an error description.
 */
@JsExport
fun cborToDiagnostic(text: String): String {
    try {
        val bytes = text.fromHex()
        val dataItem = Cbor.decode(bytes)
        return Cbor.toDiagnostics(dataItem,
        setOf(DiagnosticOption.EMBEDDED_CBOR, DiagnosticOption.PRETTY_PRINT))
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        return "Error decoding: ${e.message}"
    }
}