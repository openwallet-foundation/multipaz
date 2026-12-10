package org.multipaz.verification

/**
 * What a verifier accepts in a Delegated SD-JWT (`draft-ietf-oauth-delegate-sd-jwt`), beyond that
 * it accepts one at all: a `null` parameter (the default) refuses delegation entirely.
 *
 * A non-`null` policy enables Delegated SD-JWT acceptance for **every** SD-JWT credential query
 * in the response or record being verified, not only queries whose transaction data holds a
 * delegating [org.multipaz.documenttype.TransactionType] — a query without one is still accepted
 * if its presentation is a delegation, and the type's `verifySdJwtDelegation()` is a no-op when
 * the type does not declare `delegates`. A caller that expects delegation only for specific
 * queries must check [JsonVerifiedPresentation.delegation] on every returned presentation.
 *
 * @property allowOpenDelegation whether a `dSD-JWT` may end open, with a hop that names a further
 *   key in `cnf` and no final key binding. A verifier which expects the chain to end with a key
 *   binding must not accept one; the receiver of a wallet's response to an agent does.
 * @property allowMultipleDelegatePayloads whether the final hop may carry several mandates. The
 *   wallet answers several items of one transaction type with a single hop, so a verifier that
 *   sent several and expects them back must allow this.
 */
data class DelegationPolicy(
    val allowOpenDelegation: Boolean = false,
    val allowMultipleDelegatePayloads: Boolean = false,
)
