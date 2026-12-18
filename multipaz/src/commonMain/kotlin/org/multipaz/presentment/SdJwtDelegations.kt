package org.multipaz.presentment

import kotlinx.serialization.json.JsonObjectBuilder
import org.multipaz.credential.Credential
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.requireValid
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Instant

/**
 * The delegation the transaction data of a presentment asks for, if any, whether the request is
 * OpenID4VP or ISO/IEC 18013-5.
 *
 * A type that returns a delegation must declare it with [org.multipaz.documenttype.TransactionType.delegates],
 * and a type that declares it must return one for each of its items: without the latter, the
 * wallet would answer a delegating request with an ordinary SD-JWT+KB, which the verifier refuses,
 * and the refusal would come only after the person approved.
 *
 * @param credential the credential being presented.
 * @param transactionData the transaction data answered by [credential].
 * @param transactionUserInput additional data specified by the user, by transaction type.
 * @return the delegation to perform, the one of every item of the one type that delegates
 *   combined, or `null` if none does.
 * @throws IllegalStateException if a type returns a delegation without declaring it, a type
 *   that declares it returns none, more than one transaction type delegates, or the delegations
 *   of one type cannot be combined.
 * @throws CancellationException if the coroutine is cancelled.
 */
@Throws(IllegalStateException::class, CancellationException::class)
internal suspend fun requestedSdJwtDelegation(
    credential: Credential,
    transactionData: List<TransactionData<*>>,
    transactionUserInput: Map<String, TransactionUserInput>,
): SdJwtDelegation? {
    val delegations = mutableListOf<Pair<TransactionType<*>, SdJwtDelegation>>()
    for (data in transactionData) {
        // This runs before the response is generated (and before the credential's use is counted),
        // so gate it the same way as generateMdocResponseElements() and
        // generateSdJwtResponseClaims(): a type that requires acceptance is refused here too.
        data.type.checkPresentationAllowed(transactionUserInput[data.type.identifier])
        val delegation = data.generateSdJwtDelegation(
            credential,
            transactionUserInput[data.type.identifier],
        )
        if (delegation != null) {
            // A type that returns a delegation has to declare it, so one that silently starts
            // delegating is caught here, with the type named, and not only after the person
            // approved.
            check(data.type.delegates) {
                "Transaction type '${data.type.identifier}' returned a delegation but does not set 'delegates'"
            }
            delegations.add(data.type to delegation)
        } else if (data.type.delegates) {
            // A type that declares it delegates has to produce a delegation for each of its
            // items: without this the wallet would answer a delegating request with an ordinary
            // SD-JWT+KB, which the verifier refuses, and the refusal would come only after the
            // person approved and the use was counted.
            throw IllegalStateException(
                "Transaction type '${data.type.identifier}' delegates but generated no delegation " +
                    "for one of its items"
            )
        }
    }
    check(delegations.map { (type, _) -> type }.distinct().size <= 1) {
        "At most one transaction type may request a delegation"
    }
    // A last check that the merged delegation can be signed as asked, for types that did not run
    // `requireValid()` in their own pre-consent validation.
    return try {
        mergeSdJwtDelegations(delegations.map { (_, delegation) -> delegation })?.also { it.requireValid() }
    } catch (err: IllegalArgumentException) {
        throw IllegalStateException("Invalid requested delegation", err)
    }
}

/**
 * Presents this SD-JWT as a Delegated SD-JWT if [delegation] is given, or as an ordinary
 * SD-JWT+KB if not.
 *
 * @param kbJwtAlgorithmHeader optional explicit JOSE `alg` header for the key binding of either
 *   presentation, the override a verifier's `kb-jwt_alg_values` selected. A delegation carries
 *   it into its `KB-SD-JWT`, as an ordinary presentation carries it into its KB-JWT.
 * @return the compact serialization of the presentation.
 */
internal suspend fun SdJwt.presentOrDelegate(
    delegation: SdJwtDelegation?,
    signingKey: AsymmetricKey,
    nonce: String,
    audience: String,
    creationTime: Instant,
    kbJwtAlgorithmHeader: String? = null,
    additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit,
): String = if (delegation != null) {
    delegate(
        signingKey = signingKey,
        nonce = nonce,
        audience = audience,
        delegatePayloads = delegation.delegatePayloads,
        digestAlgorithm = delegation.digestAlgorithm,
        type = delegation.type,
        kbJwtAlgorithmHeader = kbJwtAlgorithmHeader,
        creationTime = creationTime,
        additionalClaimBuilderAction = additionalClaimBuilderAction,
    ).compactSerialization
} else {
    present(
        signingKey = signingKey,
        nonce = nonce,
        audience = audience,
        creationTime = creationTime,
        kbJwtAlgorithmHeader = kbJwtAlgorithmHeader,
        additionalClaimBuilderAction = additionalClaimBuilderAction,
    ).compactSerialization
}

/**
 * Combines delegations of the items of the (one) transaction type that delegates, as the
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
