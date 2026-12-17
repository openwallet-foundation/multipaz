package org.multipaz.mdoc.transport.request

/**
 * Kotlin representation of iOS `ISO18013MobileDocumentRequest.PresentmentRequest`.
 *
 * @property documentRequestSets alternative sets of document requests within this presentment request.
 * @property isMandatory whether satisfying this presentment request is mandatory.
 */
data class Iso18013PresentmentRequest(
    val documentRequestSets: List<Iso18013DocumentRequestSet>,
    val isMandatory: Boolean
)
