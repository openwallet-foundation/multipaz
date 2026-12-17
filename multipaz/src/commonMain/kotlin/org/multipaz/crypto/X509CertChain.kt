package org.multipaz.crypto

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborArray
import org.multipaz.util.fromBase64
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * A chain of certificates.
 *
 * @param certificates the certificates in the chain.
 */
@CborSerializationImplemented(schemaId = "62socrrUk8v-bXSe8dniBNlhAT06JKs8_DpQlH53sZQ")
data class X509CertChain(
    val certificates: List<X509Cert>
) {

    /**
     * Encodes the certificate chain as CBOR.
     *
     * If the chain has only one item a [Bstr] with the sole certificate is returned.
     * Otherwise an array of [Bstr] is returned.
     *
     * Use [fromDataItem] to decode the returned data item.
     *
     * @return the CBOR [DataItem] encoding the certificate chain.
     */
    fun toDataItem(): DataItem {
        if (certificates.size == 1) {
            return certificates[0].toDataItem()
        } else {
            return buildCborArray {
                certificates.forEach { certificate -> add(certificate.toDataItem()) }
            }
        }
    }

    /**
     * Encodes the certificate chain as JSON Array according to RFC 7515 Section 4.1.6.
     *
     * @param excludeRoot if the certificate chain has more than one certificate and the last certificate is a root
     *   certificate (self-signed), exclude it.
     * @return a [JsonElement].
     */
    fun toX5c(excludeRoot: Boolean = true): JsonElement {
        val last = certificates.last()
        val certs = if (excludeRoot && certificates.size > 1 && last.subject == last.issuer) {
            certificates.subList(0, certificates.size - 1)
        } else {
            certificates
        }
        return JsonArray(
            // NB: must keep '=' padding at the end!
            certs.map { certificate ->
                JsonPrimitive(Base64.encode(certificate.encoded.toByteArray()))
            }
        ) as JsonElement
    }

    /**
     * Encodes the certificate chain as CBOR for use in COSE 'x5chain' header parameter (label 33)
     * according to RFC 9360 Section 2.
     *
     * If [excludeRoot] is true, the certificate chain has more than one certificate, and the last
     * certificate is a root certificate (self-signed), it is excluded.
     *
     * If the resulting chain has only one certificate, a [Bstr] containing the DER-encoded certificate
     * is returned. Otherwise, a [CborArray] of [Bstr]s containing each DER-encoded certificate is returned.
     *
     * @param excludeRoot whether to exclude a self-signed root certificate if the chain has more than one certificate.
     * @return a [DataItem] representing the COSE 'x5chain'.
     */
    fun toCoseX5Chain(excludeRoot: Boolean = true): DataItem {
        val last = certificates.last()
        val certs = if (excludeRoot && certificates.size > 1 && last.subject == last.issuer) {
            certificates.subList(0, certificates.size - 1)
        } else {
            certificates
        }
        return if (certs.size == 1) {
            certs[0].toDataItem()
        } else {
            buildCborArray {
                certs.forEach { certificate -> add(certificate.toDataItem()) }
            }
        }
    }

    /**
     * Encodes the leaf signing certificate's SHA-256 hash as a CBOR `COSE_CertHash` structure for
     * use in the COSE `x5t` header parameter (label 34) according to RFC 9360 Section 2.
     *
     * @return a [DataItem] encoding `[ -16, sha256(certificates.first().encoded) ]`.
     */
    suspend fun toCoseX5t(): DataItem = certificates.first().toCoseX5t()

    /**
     * Performs certificate chain validation.
     *
     * Specifically, these checks are performed:
     *  - the chain is non-empty and every certificate has valid DER structure with matching outer
     *    and TBS `signatureAlgorithm`,
     *  - no certificate contains duplicate extension blocks or duplicate extension OIDs,
     *  - every critical extension OID in every certificate is present in [recognizedCriticalExtensions],
     *  - every certificate in the chain is cryptographically signed by the next one over its raw
     *    DER-encoded TBS bytes,
     *  - signer certificate's subject matches signed certificate's issuer,
     *  - certificates are within their validity period (already valid and not yet expired),
     *  - non-leaf certificates have `KEY_CERT_SIGN` key usage,
     *  - non-leaf certificates have basic constraints extension (when [requireBasicConstraints] is `true`,
     *    or whenever present) with:
     *    - CA flag set to `true`
     *    - path length constraint sufficient for the number of certificates in the chain
     *
     * This method does not verify trust anchors, leaf `extendedKeyUsage` / `subjectAltName` values,
     * or X.509 CRL / OCSP revocation; callers must perform trust-anchor verification (e.g., via
     * `TrustManagerInterface`), profile-specific EKU/SAN checks, and revocation checking (e.g., via
     * [X509Crl]) separately when required.
     *
     * @param validateAt time of the validation.
     * @param requireBasicConstraints if non-leaf certificates must include the basic constraints extension.
     * @param validateValidity if `validityNotBefore` / `validityNotAfter` should be checked for the leaf certificate.
     * @param validateCaValidity if `validityNotBefore` / `validityNotAfter` should be checked for non-leaf CA certificates.
     * @param recognizedCriticalExtensions set of critical X.509 extension OIDs permitted on certificates in the chain.
     * @throws X509CertChainValidationException if validation fails.
     */
    suspend fun validate(
        validateAt: Instant = Clock.System.now(),
        requireBasicConstraints: Boolean = true,
        validateValidity: Boolean = true,
        validateCaValidity: Boolean = true,
        recognizedCriticalExtensions: Set<String> = DEFAULT_RECOGNIZED_CRITICAL_EXTENSIONS,
    ) {
        if (certificates.isEmpty()) {
            throw X509CertChainValidationException.MalformedCertificate("certificate chain is empty")
        }
        for (certificate in certificates) {
            try {
                certificate.validateStructure()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw X509CertChainValidationException.MalformedCertificate(
                    reason = e.message ?: "invalid certificate encoding",
                    cause = e
                )
            }
            val duplicateOid = try {
                certificate.findDuplicateExtensionOid()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw X509CertChainValidationException.MalformedCertificate(
                    reason = e.message ?: "invalid extensions",
                    cause = e
                )
            }
            if (duplicateOid != null) {
                throw X509CertChainValidationException.DuplicateExtension(duplicateOid)
            }
            val criticalOids = try {
                certificate.criticalExtensionOIDs
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw X509CertChainValidationException.MalformedCertificate(
                    reason = e.message ?: "invalid critical extensions",
                    cause = e
                )
            }
            for (oid in criticalOids) {
                if (oid !in recognizedCriticalExtensions) {
                    throw X509CertChainValidationException.UnknownCriticalExtension(oid)
                }
            }
        }
        for (i in 0 until certificates.size - 1) {
            try {
                certificates[i].verify(certificates[i + 1].publicKey)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw X509CertChainValidationException.Signature()
            }
        }
        var previous: X509Cert? = null
        for ((index, certificate) in certificates.withIndex()) {
            try {
                if (previous != null) {
                    if (previous.issuer != certificate.subject) {
                        throw X509CertChainValidationException.SubjectIssuerMismatch()
                    }
                    if (!certificate.keyUsage.contains(X509KeyUsage.KEY_CERT_SIGN)) {
                        throw X509CertChainValidationException.KeyUsageMissing()
                    }
                    val basicConstraints = certificate.basicConstraints
                    if (basicConstraints == null) {
                        if (requireBasicConstraints) {
                            throw X509CertChainValidationException.BasicConstraintsMissing()
                        }
                    } else {
                        if (!basicConstraints.first) {
                            throw X509CertChainValidationException.BasicConstraintsNotCA()
                        }
                        val maxPathLength = basicConstraints.second
                        if (maxPathLength != null) {
                            // the leaf is not counted in path length constraints
                            val pathLength = index - 1
                            if (pathLength > maxPathLength) {
                                throw X509CertChainValidationException.BasicConstraintsPathLength()
                            }
                        }
                    }
                }
                previous = certificate
                val shouldCheckValidity = if (index == 0) {
                    validateValidity
                } else {
                    validateValidity && validateCaValidity
                }
                if (shouldCheckValidity) {
                    if (certificate.validityNotAfter < validateAt) {
                        throw X509CertChainValidationException.Expired(certificate.validityNotAfter)
                    }
                    if (certificate.validityNotBefore > validateAt) {
                        throw X509CertChainValidationException.NotYetValid(certificate.validityNotBefore)
                    }
                }
            } catch (e: X509CertChainValidationException) {
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw X509CertChainValidationException.MalformedCertificate(
                    reason = e.message ?: "invalid certificate fields",
                    cause = e
                )
            }
        }
    }

    companion object {
        /**
         * Default set of critical X.509 extension OIDs accepted by [validate].
         *
         * Certificates containing critical extensions outside this set are rejected unless the caller
         * explicitly adds their OIDs via `recognizedCriticalExtensions` and validates them separately.
         */
        val DEFAULT_RECOGNIZED_CRITICAL_EXTENSIONS: Set<String> = setOf(
            OID.X509_EXTENSION_KEY_USAGE.oid,
            OID.X509_EXTENSION_BASIC_CONSTRAINTS.oid,
            OID.X509_EXTENSION_EXTENDED_KEY_USAGE.oid,
            OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
        )
        /**
         * Decodes a certificate chain from CBOR.
         *
         * See [Certificate.toDataItem] for the expected encoding.
         *
         * @param dataItem the CBOR data item to decode.
         * @return the certificate chain.
         */
        fun fromDataItem(dataItem: DataItem): X509CertChain {
            val certificates: List<X509Cert> =
                if (dataItem is CborArray) {
                    dataItem.items.map { item -> item.asX509Cert }.toList()
                } else {
                    listOf(dataItem.asX509Cert)
                }
            return X509CertChain(certificates)
        }

        /**
         * Decodes a certificate chain encoded according to RFC 7515 Section 4.1.6.
         *
         * @param x5c the JSON array containing Base64-encoded DER certificates.
         * @return the certificate chain.
         */
        fun fromX5c(x5c: JsonElement): X509CertChain {
            require(x5c is JsonArray)
            // NB: expected encoding is base64 (not base64url) with '=' padding. We are more lax
            // and accept base64 with or without padding.
            return X509CertChain(x5c.map { X509Cert(it.jsonPrimitive.content.fromBase64()) })
        }
    }
}
