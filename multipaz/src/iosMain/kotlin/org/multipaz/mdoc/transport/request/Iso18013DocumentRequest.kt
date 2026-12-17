package org.multipaz.mdoc.transport.request

/**
 * Kotlin representation of iOS `ISO18013MobileDocumentRequest.DocumentRequest`.
 *
 * @property docType ISO mdoc document type requested.
 * @property nameSpaces requested namespaces mapped to element identifiers and [Iso18013ElementInfo].
 */
data class Iso18013DocumentRequest(
    val docType: String,
    val nameSpaces: Map<String, Map<String, Iso18013ElementInfo>>
)
