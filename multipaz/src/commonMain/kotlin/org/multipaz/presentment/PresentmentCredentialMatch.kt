package org.multipaz.presentment

import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.claim.Claim
import org.multipaz.claim.JsonClaim
import org.multipaz.credential.Credential
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.RequestedClaim
import org.multipaz.trustmanagement.TrustMetadata

/**
 * A match of a particular [Credential] from [org.multipaz.document.DocumentStore] for presentment.
 *
 * Callers rendering consent prompts, evaluating consent risk/purpose/simple-consent policies, or
 * recording audit logs must account for all claims released on the wire via [disclosedClaims] (or
 * both [claims] and [additionalDisclosedClaims]), rather than reading [claims] alone.
 *
 * @property credential the [Credential] to present.
 * @property claims the claims requested by the relying party along with their resolved values.
 * @property source the source for the request for the match.
 * @property transactionData list of transaction data to use for this credential presentment.
 * @property transactionUserInput additional user input for transactions, indexed by the transaction
 *   type identifier.
 * @property faceMatchNeeded whether face matching is needed for this credential presentment.
 * @property chv1Requested whether ISO/IEC 23220-5 `chv_1` was requested in the matched claim set or permutation.
 * @property encryptionRequested whether the resulting credential is requested to be encrypted to a third party.
 * @property encryptionTargetIdentities the candidate certificate chains and resolved trust metadata for
 *   the encryption recipient, if supplied.
 * @property additionalDisclosedClaims unrequested claims that will still be revealed on the wire due
 *   to credential disclosure granularity (for example, plain sibling members inside a kept flat
 *   SD-JWT parent disclosure or non-protocol user claims sitting in the clear in the JWT payload).
 */
data class PresentmentCredentialMatch(
    val credential: Credential,
    val claims: Map<RequestedClaim, Claim>,
    val source: PresentmentCredentialMatchSource,
    val transactionData: List<TransactionData<*>>,
    val transactionUserInput: Map<String, TransactionUserInput> = emptyMap(),
    val faceMatchNeeded: Boolean = false,
    val chv1Requested: Boolean = false,
    val encryptionRequested: Boolean = false,
    val encryptionTargetIdentities: List<EncryptionTargetIdentity> = emptyList(),
    val additionalDisclosedClaims: List<Claim> = emptyList(),
) {
    init {
        require(encryptionRequested || encryptionTargetIdentities.isEmpty()) {
            "encryptionTargetIdentities must be empty when encryptionRequested is false"
        }
    }

    /**
     * Trust metadata for the encryption target, derived from the first trusted entry in
     * [encryptionTargetIdentities], or `null` if none is in a configured trust list.
     */
    val encryptionTargetTrustMetadata: TrustMetadata?
        get() = encryptionTargetIdentities.firstNotNullOfOrNull { it.trustMetadata }
    /**
     * All claims that will be released on the wire for this match: the requested [claims] values
     * combined with [additionalDisclosedClaims], deduplicated.
     */
    val disclosedClaims: List<Claim>
        get() = combineDisclosedClaims(claims, additionalDisclosedClaims)

    /**
     * All released claims in [disclosedClaims] that are not flagged with `intentToRetain`.
     */
    val nonRetainedDisclosedClaims: List<Claim>
        get() = partitionDisclosedClaimsByRetention(claims, additionalDisclosedClaims).first

    /**
     * All released claims in [disclosedClaims] that are flagged with `intentToRetain` (or
     * propagated from a retained parent disclosure).
     */
    val retainedDisclosedClaims: List<Claim>
        get() = partitionDisclosedClaimsByRetention(claims, additionalDisclosedClaims).second
}

internal fun combineDisclosedClaims(
    claims: Map<RequestedClaim, Claim>,
    additionalDisclosedClaims: List<Claim>,
): List<Claim> = if (additionalDisclosedClaims.isEmpty()) {
    claims.values.toList()
} else {
    (claims.values + additionalDisclosedClaims).distinct()
}

internal fun partitionDisclosedClaimsByRetention(
    claims: Map<RequestedClaim, Claim>,
    additionalDisclosedClaims: List<Claim>,
): Pair<List<Claim>, List<Claim>> {
    val nonRetainedRequested = mutableListOf<Claim>()
    val retainedRequested = mutableListOf<Claim>()
    for ((requestedClaim, claim) in claims) {
        if (requestedClaim is MdocRequestedClaim && requestedClaim.intentToRetain) {
            retainedRequested.add(claim)
        } else {
            nonRetainedRequested.add(claim)
        }
    }
    if (additionalDisclosedClaims.isEmpty()) {
        return nonRetainedRequested to retainedRequested
    }
    val (extraNonRetained, extraRetained) =
        partitionAdditionalDisclosedClaimsByRetention(claims, additionalDisclosedClaims)
    return (nonRetainedRequested + extraNonRetained).distinct() to
        (retainedRequested + extraRetained).distinct()
}

internal fun partitionAdditionalDisclosedClaimsByRetention(
    claims: Map<RequestedClaim, Claim>,
    additionalDisclosedClaims: List<Claim>,
): Pair<List<Claim>, List<Claim>> {
    if (additionalDisclosedClaims.isEmpty()) {
        return emptyList<Claim>() to emptyList()
    }
    var anyRetained = false
    val retainedRootKeys = mutableSetOf<String>()
    val nonRetainedRootKeys = mutableSetOf<String>()
    for ((requestedClaim, claim) in claims) {
        val isRetained = requestedClaim is MdocRequestedClaim && requestedClaim.intentToRetain
        if (isRetained) {
            anyRetained = true
        }
        val rootKey = (claim as? JsonClaim)?.claimPath?.firstOrNull()
            ?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
        if (rootKey != null) {
            if (isRetained) {
                retainedRootKeys.add(rootKey)
            } else {
                nonRetainedRootKeys.add(rootKey)
            }
        }
    }
    if (!anyRetained) {
        return additionalDisclosedClaims to emptyList()
    }
    val nonRetained = mutableListOf<Claim>()
    val retained = mutableListOf<Claim>()
    for (extra in additionalDisclosedClaims) {
        val rootKey = (extra as? JsonClaim)?.claimPath?.firstOrNull()
            ?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
        val isRetained = when (rootKey) {
            in retainedRootKeys -> true
            in nonRetainedRootKeys -> false
            else -> true
        }
        if (isRetained) {
            retained.add(extra)
        } else {
            nonRetained.add(extra)
        }
    }
    return nonRetained to retained
}
