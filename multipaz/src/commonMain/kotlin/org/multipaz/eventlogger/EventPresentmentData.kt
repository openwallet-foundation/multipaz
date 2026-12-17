package org.multipaz.eventlogger

import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.crypto.X509CertChain
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.trustmanagement.TrustMetadata

/**
 * High-level data involved in a presentment event.
 *
 * This data structure is designed to work for any credential type so the UI
 * can show a simple overview. More detailed data is available in each of the [Event]-derived
 * classes which include this data structure.
 *
 * @property requesterName the name of the requester, if available.
 * @property requesterCertChain the certificate chain of the requester if available.
 * @property trustMetadata a [TrustMetadata] of the requester or `null`.
 * @property requestedDocuments list of requested documents and claims.
 */
@CborSerializable
data class EventPresentmentData(
    val requesterName: String?,
    val requesterCertChain: X509CertChain?,
    val trustMetadata: TrustMetadata?,
    val requestedDocuments: List<EventPresentmentDataDocument>
    // TODO: include high-level view of transaction data in this data structure.
) {

    companion object {
        /**
         * Creates a [EventPresentmentData] from a [PresentmentSelection].
         *
         * @param selection the [PresentmentSelection] to create the [EventPresentmentData] from.
         * @param requester the requester of the data.
         * @param trustedRequesterIdentity the [TrustedRequesterIdentity] of the requester, or `null` if untrusted.
         * @return a [EventPresentmentData].
         */
        fun fromPresentmentSelection(
            selection: PresentmentSelection,
            requester: Requester,
            trustedRequesterIdentity: TrustedRequesterIdentity?,
        ): EventPresentmentData {
            var requesterName: String? = null
            if (trustedRequesterIdentity != null) {
                requesterName = trustedRequesterIdentity.trustMetadata.displayName
            } else if (requester.isWebOrigin) {
                requesterName = requester.origin
            }

            val requestedDocuments = mutableListOf<EventPresentmentDataDocument>()
            selection.matches.forEach { match ->
                requestedDocuments.add(EventPresentmentDataDocument(
                    documentId = match.credential.document.identifier,
                    documentName = match.credential.document.displayName,
                    claims = match.claims,
                    additionalDisclosedClaims = match.additionalDisclosedClaims,
                ))
            }

            return EventPresentmentData(
                requesterName = requesterName,
                trustMetadata = trustedRequesterIdentity?.trustMetadata,
                requesterCertChain = trustedRequesterIdentity?.identity?.certChain,
                requestedDocuments = requestedDocuments
            )
        }
    }
}
