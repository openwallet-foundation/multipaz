package org.multipaz.provisioning

import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.securearea.KeyAttestation

/**
 * Public key id and its attestation.
 *
 * @property credentialId identifier of the pending credential to which the key is bound.
 * @property keyAttestation attestation for the credential's key.
 */
@CborSerializable
class CredentialKeyAttestation(
    val credentialId: String,
    val keyAttestation: KeyAttestation
) {
    companion object
}