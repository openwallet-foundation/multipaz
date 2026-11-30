package org.multipaz.presentment

import kotlinx.serialization.json.JsonObjectBuilder
import org.multipaz.credential.Credential
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.sdjwt.SdJwt
import kotlin.time.Instant

/**
 * The delegation the transaction data of a presentment asks for, if any, whether the request is
 * OpenID4VP or ISO/IEC 18013-5.
 *
 * @param credential the credential being presented.
 * @param transactionData the transaction data answered by [credential].
 * @param transactionUserInput additional data specified by the user, by transaction type.
 * @return the delegation to perform, the one of every item of the one type that delegates
 *   combined, or `null` if none does.
 * @throws IllegalStateException if more than one transaction type delegates, or the delegations
 *   of one type cannot be combined.
 */
internal suspend fun requestedSdJwtDelegation(
    credential: Credential,
    transactionData: List<TransactionData<*>>,
    transactionUserInput: Map<String, TransactionUserInput>,
): SdJwtDelegation? {
    val delegations = transactionData.mapNotNull { data ->
        data.generateSdJwtDelegation(
            credential,
            transactionUserInput[data.type.identifier]
        )?.let { data.type to it }
    }
    check(delegations.map { (type, _) -> type }.distinct().size <= 1) {
        "At most one transaction type may request a delegation"
    }
    return mergeSdJwtDelegations(delegations.map { (_, delegation) -> delegation })
}

/**
 * Presents this SD-JWT as a Delegated SD-JWT if [delegation] is given, or as an ordinary
 * SD-JWT+KB if not.
 *
 * @return the compact serialization of the presentation.
 */
internal suspend fun SdJwt.presentOrDelegate(
    delegation: SdJwtDelegation?,
    signingKey: AsymmetricKey,
    nonce: String,
    audience: String,
    creationTime: Instant,
    additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit,
): String = if (delegation != null) {
    delegate(
        signingKey = signingKey,
        nonce = nonce,
        audience = audience,
        delegatePayloads = delegation.delegatePayloads,
        digestAlgorithm = delegation.digestAlgorithm,
        type = delegation.type,
        creationTime = creationTime,
        additionalClaimBuilderAction = additionalClaimBuilderAction,
    ).compactSerialization
} else {
    present(
        signingKey = signingKey,
        nonce = nonce,
        audience = audience,
        creationTime = creationTime,
        additionalClaimBuilderAction = additionalClaimBuilderAction,
    ).compactSerialization
}

/**
 * Combines the delegations of the items of the one transaction type that delegates, as the
 * Delegated SD-JWT carries the mandates of all of them in one hop.
 *
 * @return the combined delegation or `null` if there is none.
 * @throws IllegalStateException if they disagree on the digest algorithm or the `typ`.
 */
internal fun mergeSdJwtDelegations(delegations: List<SdJwtDelegation>): SdJwtDelegation? {
    if (delegations.size <= 1) return delegations.singleOrNull()
    check(delegations.map { it.digestAlgorithm }.distinct().size == 1) {
        "Delegations of one transaction type use different digest algorithms"
    }
    check(delegations.map { it.type }.distinct().size == 1) {
        "Delegations of one transaction type ask for different key binding types"
    }
    return SdJwtDelegation(
        delegatePayloads = delegations.flatMap { it.delegatePayloads },
        type = delegations.first().type,
        digestAlgorithm = delegations.first().digestAlgorithm,
    )
}
