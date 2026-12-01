package org.multipaz.request

import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.X509CertChain
import org.multipaz.util.toBase64Url
import kotlin.coroutines.cancellation.CancellationException

/**
 * [RequesterIdentity] in the context of OpenID4VP protocol.
 *
 * Callers processing signed OpenID4VP requests should validate and construct identities with
 * [fromSignedRequest]; `OpenID4VP.generateResponse()` also enforces [fromSignedRequest] across all
 * supplied identities.
 *
 * @property certChain certificate chain associated with a signature
 * @property clientId OpenID4VP `client_id` parameter; different identities may use different
 *  client ids
 */
data class OpenID4VPRequesterIdentity(
    override val certChain: X509CertChain,
    val clientId: String
): RequesterIdentity() {
    companion object {
        private const val X509_SAN_DNS_PREFIX = "x509_san_dns:"
        private const val X509_HASH_PREFIX = "x509_hash:"
        private const val ORIGIN_PREFIX = "origin:"
        private const val WEB_ORIGIN_PREFIX = "web-origin:"
        private const val REDIRECT_URI_PREFIX = "redirect_uri:"

        /**
         * Creates the identity of a signer of an OpenID4VP request, enforcing a strict allowlist of
         * Client Identifier Prefixes (`x509_san_dns:` and `x509_hash:`) and checking that [clientId]
         * is bound to [certChain].
         *
         * - `x509_san_dns:` (OpenID4VP 1.0 Section 5.9.3): the Client Identifier without the prefix
         *   must be a non-empty, non-wildcard DNS name matching a `dNSName` subject alternative name
         *   of the leaf certificate (case-insensitive).
         * - `x509_hash:` (OpenID4VP 1.0 Section 5.9.3): the Client Identifier without the prefix
         *   must match the unpadded base64url-encoded SHA-256 hash of the DER-encoded leaf certificate.
         *
         * Reserved origin prefixes (`origin:`, `web-origin:`), unsigned-only `redirect_uri:`, and
         * all other or unprefixed values are rejected with [IllegalArgumentException].
         *
         * Note: This method verifies only the binding between [clientId] and [certChain]; callers
         * remain responsible for verifying the request JWS signature against the leaf certificate's
         * public key and validating/trusting [certChain].
         *
         * @param certChain the certificate chain the request was signed with, leaf certificate first.
         * @param clientId the `client_id` of the request.
         * @return the validated identity.
         * @throws IllegalArgumentException if [certChain] is empty, [clientId] uses a disallowed or
         *   unsupported prefix, or [clientId] is not bound to [certChain].
         */
        @Throws(IllegalArgumentException::class, CancellationException::class)
        suspend fun fromSignedRequest(certChain: X509CertChain, clientId: String): OpenID4VPRequesterIdentity {
            require(certChain.certificates.isNotEmpty()) {
                "Certificate chain must not be empty"
            }
            val leafCert = certChain.certificates.first()
            when {
                clientId.startsWith(X509_SAN_DNS_PREFIX) -> {
                    val dnsName = clientId.substring(X509_SAN_DNS_PREFIX.length)
                    require(
                        dnsName.isNotEmpty() &&
                            !dnsName.contains('*') &&
                            dnsName.none { it.isWhitespace() || it == '/' || it == ':' }
                    ) {
                        "client_id '$clientId' contains an invalid or wildcard dNSName"
                    }
                    val leafDnsNames = leafCert.subjectAlternativeNameDnsNames
                    require(leafDnsNames.any { it.equals(dnsName, ignoreCase = true) }) {
                        "client_id '$clientId' does not match a dNSName subject alternative name of the leaf " +
                            "certificate: $leafDnsNames"
                    }
                }
                clientId.startsWith(X509_HASH_PREFIX) -> {
                    val expectedHash = clientId.substring(X509_HASH_PREFIX.length)
                    val actualHash = Crypto.digest(Algorithm.SHA256, leafCert.encoded.toByteArray()).toBase64Url()
                    require(expectedHash == actualHash) {
                        "client_id '$clientId' does not match leaf certificate SHA-256 hash '$actualHash'"
                    }
                }
                clientId.startsWith(ORIGIN_PREFIX) || clientId.startsWith(WEB_ORIGIN_PREFIX) -> {
                    throw IllegalArgumentException(
                        "client_id '$clientId' uses a reserved origin prefix that MUST NOT be accepted in " +
                            "signed requests"
                    )
                }
                clientId.startsWith(REDIRECT_URI_PREFIX) -> {
                    throw IllegalArgumentException(
                        "client_id '$clientId' with 'redirect_uri:' prefix cannot be used in signed requests"
                    )
                }
                else -> {
                    throw IllegalArgumentException(
                        "Unsupported or unbound client_id '$clientId' in signed request; only " +
                            "'x509_san_dns:' and 'x509_hash:' are supported"
                    )
                }
            }
            return OpenID4VPRequesterIdentity(certChain, clientId)
        }
    }
}
