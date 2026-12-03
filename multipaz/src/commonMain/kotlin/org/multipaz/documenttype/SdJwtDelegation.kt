package org.multipaz.documenttype

import org.multipaz.crypto.Algorithm
import org.multipaz.sdjwt.DelegatePayload

/**
 * A request, made by a [TransactionType], to delegate authority via a Delegated SD-JWT
 * (draft-ietf-oauth-delegate-sd-jwt) instead of presenting an ordinary SD-JWT+KB.
 *
 * @property delegatePayloads the mandates to put in the `delegate_payload` of the new hop.
 * @property type optional `typ` header override, `null` selects it from the presence of `cnf`.
 * @property digestAlgorithm the algorithm of the digests in `delegate_payload`, named by
 *   `_sd_alg`; SHA-256 by default.
 */
data class SdJwtDelegation(
    val delegatePayloads: List<DelegatePayload>,
    val type: String? = null,
    val digestAlgorithm: Algorithm = Algorithm.SHA256,
)
