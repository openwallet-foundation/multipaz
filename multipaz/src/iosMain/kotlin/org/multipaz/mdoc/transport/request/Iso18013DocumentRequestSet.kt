package org.multipaz.mdoc.transport.request

/**
 * Kotlin representation of iOS `ISO18013MobileDocumentRequest.DocumentRequestSet`.
 *
 * @property requests set of document requests that must be satisfied together.
 */
data class Iso18013DocumentRequestSet(
    val requests: List<Iso18013DocumentRequest>
)