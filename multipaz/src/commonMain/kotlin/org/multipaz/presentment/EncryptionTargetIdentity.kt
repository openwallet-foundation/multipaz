package org.multipaz.presentment

import org.multipaz.crypto.X509CertChain
import org.multipaz.trustmanagement.TrustMetadata

/**
 * Identity and optional resolved trust metadata for a third-party encryption target
 * advertised in a credential request.
 *
 * @property certChain the X.509 certificate chain identifying the encryption target.
 * @property trustMetadata resolved trust metadata for [certChain], or `null` if [certChain]
 *   is not in a configured trust list.
 */
data class EncryptionTargetIdentity(
    val certChain: X509CertChain,
    val trustMetadata: TrustMetadata? = null,
)
