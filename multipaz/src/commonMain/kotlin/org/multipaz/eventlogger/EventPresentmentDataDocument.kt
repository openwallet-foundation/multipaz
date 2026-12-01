package org.multipaz.eventlogger

import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.claim.Claim
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.presentment.combineDisclosedClaims
import org.multipaz.presentment.partitionDisclosedClaimsByRetention
import org.multipaz.request.RequestedClaim

/**
 * A document requested in a presentment event.
 *
 * Callers rendering or auditing released claims should read [disclosedClaims] (or both [claims] and
 * [additionalDisclosedClaims]) rather than [claims] alone.
 *
 * @property documentId the document identifier.
 * @property documentName the name of the document or `null`.
 * @property claims the requested claims.
 * @property additionalDisclosedClaims unrequested claims that were also released on the wire due
 *   to credential disclosure granularity (for example, plain sibling members inside a kept flat
 *   SD-JWT parent disclosure or non-protocol user claims sitting in the clear in the JWT payload).
 */
@CborSerializationImplemented(schemaId = "")
data class EventPresentmentDataDocument(
    val documentId: String,
    val documentName: String?,
    val claims: Map<RequestedClaim, Claim>,
    val additionalDisclosedClaims: List<Claim> = emptyList(),
) {
    /**
     * All claims released for this document: [claims] values combined with
     * [additionalDisclosedClaims], deduplicated.
     */
    val disclosedClaims: List<Claim>
        get() = combineDisclosedClaims(claims, additionalDisclosedClaims)

    /**
     * All released claims in [disclosedClaims] that were not flagged with `intentToRetain`.
     */
    val nonRetainedDisclosedClaims: List<Claim>
        get() = partitionDisclosedClaimsByRetention(claims, additionalDisclosedClaims).first

    /**
     * All released claims in [disclosedClaims] that were flagged with `intentToRetain` (or
     * propagated from a retained parent disclosure).
     */
    val retainedDisclosedClaims: List<Claim>
        get() = partitionDisclosedClaimsByRetention(claims, additionalDisclosedClaims).second

    /**
     * Serializes [EventPresentmentDataDocument] to CBOR.
     *
     * Note that [DocumentAttribute] values in [claims] and [additionalDisclosedClaims] won't be
     * serialized.
     *
     * @return a [DataItem].
     */
    fun toDataItem() = buildCborMap {
        put("documentId", documentId)
        documentName?.let {
            put("documentName", documentName)
        }
        putCborMap("requestedClaims") {
            claims.forEach { (requestedClaim, claim) ->
                put(requestedClaim.toDataItem(), claim.toDataItem())
            }
        }
        if (additionalDisclosedClaims.isNotEmpty()) {
            putCborArray("additionalDisclosedClaims") {
                additionalDisclosedClaims.forEach { claim ->
                    add(claim.toDataItem())
                }
            }
        }
    }

    companion object {
        /**
         * Creates a [EventPresentmentDataDocument] previously serialized with [EventPresentmentDataDocument.toDataItem].
         *
         * @param dataItem a [DataItem].
         * @param documentTypeRepository if not `null`, will be used to look up a [DocumentAttribute] for the claim.
         * @return a new [EventPresentmentDataDocument].
         */
        fun fromDataItem(
            dataItem: DataItem,
            documentTypeRepository: DocumentTypeRepository? = null
        ): EventPresentmentDataDocument {
            val documentId = dataItem["documentId"].asTstr
            val documentName = dataItem.getOrNull("documentName")?.asTstr
            val claims = dataItem["requestedClaims"].asMap.entries.associate { (requestedClaimDataItem, claimDataItem) ->
                RequestedClaim.fromDataItem(requestedClaimDataItem) to
                        Claim.fromDataItem(claimDataItem, documentTypeRepository)
            }
            val additionalDisclosedClaims = dataItem.getOrNull("additionalDisclosedClaims")
                ?.asArray
                ?.map { Claim.fromDataItem(it, documentTypeRepository) }
                ?: emptyList()
            return EventPresentmentDataDocument(
                documentId = documentId,
                documentName = documentName,
                claims = claims,
                additionalDisclosedClaims = additionalDisclosedClaims,
            )
        }
    }
}
