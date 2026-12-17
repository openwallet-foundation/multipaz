package org.multipaz.provisioning

import org.multipaz.securearea.KeyAttestation

/**
 * Provides keys to which credentials are to be bound and key proofing information.
 */
sealed class KeyBindingInfo {
    /** Credential is not bound to keys. */
    data object Keyless: KeyBindingInfo()

    /**
     * Keys are supplied using Openid4Vci-defined proof-of-possession JWT.
     *
     * `kid` header claim in JWT must correspond to the pending credential id.
     *
     * @property jwtList list of OpenID4VCI proof-of-possession JWTs.
     */
    data class OpenidProofOfPossession(
        val jwtList: List<String>
    ): KeyBindingInfo()

    /**
     * Keys are supplied using [KeyAttestation] objects.
     *
     * @property attestations list of [CredentialKeyAttestation] objects pairing credential IDs with
     *   their key attestations.
     */
    data class Attestation(
        val attestations: List<CredentialKeyAttestation>
    ): KeyBindingInfo()
}