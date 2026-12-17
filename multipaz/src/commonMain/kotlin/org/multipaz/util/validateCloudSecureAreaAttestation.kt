package org.multipaz.util

import org.multipaz.asn1.OID
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.X509CertChain
import org.multipaz.certext.MultipazExtension
import kotlinx.io.bytestring.ByteString
import org.multipaz.certext.fromCbor

private const val TAG = "validateCloudSecureAreaAttestation"

/**
 * Checks whether the leaf certificate in [chain] carries the Multipaz X.509 extension
 * ([OID.X509_EXTENSION_MULTIPAZ_EXTENSION]).
 *
 * This only checks for the presence of the extension on the first certificate and does not
 * parse its payload or validate the certificate chain.
 *
 * @param chain the certificate chain to inspect.
 * @return `true` if the leaf certificate contains the Multipaz extension, `false` otherwise.
 */
fun isCloudKeyAttestation(chain: X509CertChain): Boolean {
    return chain.certificates.first()
        .getExtensionValue(OID.X509_EXTENSION_MULTIPAZ_EXTENSION.oid) != null
}

/**
 * Validates a Cloud Secure Area key attestation certificate chain against an expected [nonce]
 * and set of [trustedRootKeys].
 *
 * Validates [chain], verifies that the leaf certificate's [MultipazExtension] contains a
 * `cloudKeyAttestation` entry whose challenge equals [nonce], and checks that the root
 * certificate's EC public key matches one of [trustedRootKeys].
 *
 * @param chain the attestation certificate chain to validate.
 * @param nonce the expected attestation challenge bytes.
 * @param trustedRootKeys set of CBOR-encoded trusted root EC public keys.
 * @throws org.multipaz.crypto.X509CertChainValidationException if [chain] fails certificate validation.
 * @throws IllegalStateException if the leaf certificate lacks the Multipaz extension, lacks
 *   cloud key attestation data, or its challenge does not match [nonce].
 * @throws IllegalArgumentException if the extension CBOR is malformed or the root certificate's
 *   public key is not in [trustedRootKeys].
 */
suspend fun validateCloudKeyAttestation(
    chain: X509CertChain,
    nonce: ByteString,
    trustedRootKeys: Set<ByteString>
) {
    chain.validate()
    val certificates = chain.certificates
    val leafX509Cert = certificates.first()
    val extensionDerEncodedString = leafX509Cert.getExtensionValue(OID.X509_EXTENSION_MULTIPAZ_EXTENSION.oid)
        ?: throw IllegalStateException(
            "No attestation extension at OID ${OID.X509_EXTENSION_MULTIPAZ_EXTENSION.oid}")

    val extension = MultipazExtension.fromCbor(extensionDerEncodedString)
    if (extension.cloudKeyAttestation == null || extension.cloudKeyAttestation.challenge != nonce) {
        throw IllegalStateException("Challenge in attestation does match expected nonce")
    }

    val rootPublicKey = certificates.last().ecPublicKey.toDataItem()
    val trusted = trustedRootKeys.firstOrNull { trustedKey ->
        Cbor.decode(trustedKey) == rootPublicKey
    }

    if (trusted == null) {
        throw IllegalArgumentException("Unexpected cloud attestation root")
    }
}