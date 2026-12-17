package org.multipaz.provisioning

import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.crypto.Algorithm
import org.multipaz.securearea.KeyAttestation

/**
 * Type of [KeyBindingInfo] that credential issuer expects in [ProvisioningClient.obtainCredentials]
 * call.
 */
@CborSerializable
sealed class KeyBindingType {
    /**
     * No key binding, [KeyBindingInfo.Keyless] should be used.
     */
    object Keyless: KeyBindingType()

    /**
     * Binding key(s) should be sent along with Openid4Vci-formatted proof-of-possession using
     * [KeyBindingInfo.OpenidProofOfPossession].
     *
     * @property algorithm signing [Algorithm] for the binding key and proof-of-possession JWT.
     * @property clientId client identifier used as the `iss` claim in proof-of-possession JWTs.
     * @property aud audience value used as the `aud` claim in proof-of-possession JWTs.
     */
    data class OpenidProofOfPossession(
        val algorithm: Algorithm,
        val clientId: String,
        val aud: String
    ): KeyBindingType()

    /**
     * Binding key should be sent as part of key attestation (as defined by [KeyAttestation]
     * object) using [KeyBindingInfo.Attestation].
     *
     * @property algorithm signing [Algorithm] for the binding key to attest.
     */
    data class Attestation(
        val algorithm: Algorithm
    ): KeyBindingType()

    companion object
}