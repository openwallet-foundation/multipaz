package org.multipaz.mdoc.sessionencryption

import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.EcPublicKey

/**
 * Represents an ephemeral reader public key used in session establishment.
 *
 * Contains both the decoded [EcPublicKey] and its original encoded COSE representation.
 *
 * @param publicKey the decoded ephemeral reader public key.
 * @param encodedCoseKey the original CBOR-encoded COSE key as received.
 */
data class EReaderKey(
    val publicKey: EcPublicKey,
    val encodedCoseKey: ByteString
)
