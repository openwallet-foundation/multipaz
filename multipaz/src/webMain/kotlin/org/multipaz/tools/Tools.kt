@file:OptIn(ExperimentalJsExport::class)

package org.multipaz.tools

import kotlinx.coroutines.CancellationException
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DiagnosticOption
import org.multipaz.util.fromHexByteString
import kotlin.js.ExperimentalJsExport
import kotlin.js.JsExport

@JsExport
fun cborToDiagnostic(text: String): String {
    try {
        val bytes = text.fromHexByteString()
        val dataItem = Cbor.decode(bytes)
        return Cbor.toDiagnostics(dataItem,
        setOf(DiagnosticOption.EMBEDDED_CBOR, DiagnosticOption.PRETTY_PRINT))
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        return "Error decoding: ${e.message}"
    }
}