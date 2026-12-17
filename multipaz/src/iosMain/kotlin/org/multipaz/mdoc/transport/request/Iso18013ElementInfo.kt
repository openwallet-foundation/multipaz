package org.multipaz.mdoc.transport.request

/**
 * Kotlin representation of iOS `ISO18013MobileDocumentRequest.ElementInfo`.
 *
 * @property isRetaining whether the requester indicates intent to retain the requested element.
 */
data class Iso18013ElementInfo(
    val isRetaining: Boolean
)
