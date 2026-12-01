/*
 * Copyright 2023 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.multipaz.trustmanagement

import kotlinx.coroutines.CancellationException
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509KeyUsage
import kotlin.time.Instant
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.util.toHex
import kotlin.collections.containsKey
import kotlin.collections.get

/**
 * Object with utility functions for the TrustManager.
 */
internal object TrustManagerUtil {
    /**
     * Check whether a certificate is self-signed
     */
    fun isSelfSigned(certificate: X509Cert): Boolean =
        certificate.issuer == certificate.subject

    /**
     * Check that the key usage is the creation of digital signatures.
     */
    fun checkKeyUsageDocumentSigner(certificate: X509Cert) {
        check(certificate.keyUsage.contains(X509KeyUsage.DIGITAL_SIGNATURE)) {
            "Document Signer certificate is not a signing certificate"
        }
    }

    /**
     * Verify the signature of the [certificate] with the public key of the
     * [caCertificate].
     */
    suspend fun verifySignature(certificate: X509Cert, caCertificate: X509Cert) =
        try {
            certificate.verify(caCertificate.publicKey)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalStateException(
                "Certificate '${certificate.subject}' could not be verified with the public key of CA certificate '${caCertificate.subject}'",
                e
            )
        }

    internal suspend fun verifyX509TrustChain(
        chain: List<X509Cert>,
        atTime: Instant,
        skiToTrustPoint: Map<String, TrustPoint>,
        validateCaValidity: Boolean = true,
        docType: String? = null
    ): TrustResult {
        // TODO: add support for customValidators similar to PKIXCertPathChecker
        if (chain.isEmpty()) {
            return TrustResult(
                isTrusted = false,
                error = X509CertChainValidationException.MalformedCertificate("certificate chain is empty")
            )
        }
        try {
            for (cert in chain) {
                cert.validateStructure()
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            return TrustResult(
                isTrusted = false,
                error = X509CertChainValidationException.MalformedCertificate(
                    reason = e.message ?: "invalid certificate encoding",
                    cause = e
                )
            )
        }
        try {
            val trustPoints = getAllTrustPointsForX509Cert(chain, skiToTrustPoint)
            val isIaca = docType != null || trustPoints.any { it.isIaca || it.trustManager is VicalTrustManager }
            val authorizedDocTypes = trustPoints.flatMap { it.docTypes }.distinct()
            val completeChain = buildList {
                addAll(chain)
                for (tp in trustPoints) {
                    if (!contains(tp.certificate)) {
                        add(tp.certificate)
                    }
                }
            }
            try {
                validateCertificationTrustPath(
                    certificationTrustPath = completeChain,
                    atTime = atTime,
                    validateCaValidity = validateCaValidity,
                    isIaca = isIaca
                )
                if (docType != null) {
                    val isDocTypeAuthorized = trustPoints.any { tp ->
                        (tp.trustManager !is VicalTrustManager && tp.docTypes.isEmpty()) ||
                            tp.docTypes.contains(docType)
                    }
                    if (!isDocTypeAuthorized) {
                        throw IllegalStateException(
                            "DocType '$docType' is not authorized by VICAL for certificate '${chain.first().subject.name}'"
                        )
                    }
                }
                return TrustResult(
                    isTrusted = true,
                    trustPoints = trustPoints,
                    trustChain = X509CertChain(completeChain),
                    authorizedDocTypes = authorizedDocTypes
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                // there are validation errors, but the trust chain could be built.
                return TrustResult(
                    isTrusted = false,
                    trustPoints = trustPoints,
                    trustChain = X509CertChain(completeChain),
                    error = e,
                    authorizedDocTypes = authorizedDocTypes
                )
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            // No CA certificate found for the passed in chain.
            //
            // However, handle the case where the passed in chain _is_ a trust point. This won't
            // happen for mdoc issuer auth (the IACA cert is never part of the chain) but can happen
            // with mdoc reader auth, especially at mDL test events where each participant
            // just submits a certificate for the key that their reader will be using.
            //
            if (chain.size == 1) {
                val cert = chain[0]
                val trustPoint = cert.subjectKeyIdentifier?.toHex()?.let { skiToTrustPoint[it] }
                if (trustPoint != null && cert.publicKey == trustPoint.certificate.publicKey) {
                    try {
                        X509CertChain(chain).validate(
                            validateAt = atTime,
                            validateCaValidity = validateCaValidity
                        )
                        if (isSelfSigned(cert)) {
                            verifySignature(cert, cert)
                        }
                        if (docType != null &&
                            (trustPoint.trustManager is VicalTrustManager || trustPoint.docTypes.isNotEmpty()) &&
                            !trustPoint.docTypes.contains(docType)
                        ) {
                            throw IllegalStateException(
                                "DocType '$docType' is not authorized by VICAL for certificate '${cert.subject.name}'"
                            )
                        }
                        return TrustResult(
                            isTrusted = true,
                            trustChain = X509CertChain(chain),
                            trustPoints = listOf(trustPoint),
                            error = null,
                            authorizedDocTypes = trustPoint.docTypes
                        )
                    } catch (validationException: Exception) {
                        if (validationException is CancellationException) throw validationException
                        return TrustResult(
                            isTrusted = false,
                            trustChain = X509CertChain(chain),
                            trustPoints = listOf(trustPoint),
                            error = validationException,
                            authorizedDocTypes = trustPoint.docTypes
                        )
                    }
                }
            }
            // no CA certificate could be found.
            return TrustResult(
                isTrusted = false,
                error = e
            )
        }
    }

    private fun getAllTrustPointsForX509Cert(
        chain: List<X509Cert>,
        skiToTrustPoint: Map<String, TrustPoint>
    ): List<TrustPoint> {
        val result = mutableListOf<TrustPoint>()
        val visitedSkis = mutableSetOf<String>()

        // only an exception if not a single CA certificate is found
        var caCertificate: TrustPoint = findCaCertificate(listOf(chain.last()), skiToTrustPoint)
            ?: findCaCertificate(chain, skiToTrustPoint)
            ?: throw IllegalStateException("No trusted root certificate could not be found")
        caCertificate.certificate.subjectKeyIdentifier?.toHex()?.let { visitedSkis.add(it) }
        result.add(caCertificate)

        val maxPathDepth = 32
        while (!isSelfSigned(caCertificate.certificate) && result.size < maxPathDepth) {
            val nextCaCertificate = findCaCertificate(listOf(caCertificate.certificate), skiToTrustPoint)
                ?: break
            val nextSki = nextCaCertificate.certificate.subjectKeyIdentifier?.toHex()
            if (nextSki != null && !visitedSkis.add(nextSki)) {
                break
            }
            result.add(nextCaCertificate)
            caCertificate = nextCaCertificate
        }
        return result
    }

    /**
     * Find a CA Certificate for a certificate chain.
     */
    private fun findCaCertificate(
        chain: List<X509Cert>,
        skiToTrustPoint: Map<String, TrustPoint>
    ): TrustPoint? {
        chain.forEach { cert ->
            cert.authorityKeyIdentifier?.toHex()?.let { aki ->
                if (skiToTrustPoint.containsKey(aki)) {
                    return skiToTrustPoint[aki]
                }
            }
        }
        return null
    }

    /**
     * Validate the certificate trust path.
     */
    private suspend fun validateCertificationTrustPath(
        certificationTrustPath: List<X509Cert>,
        atTime: Instant,
        validateCaValidity: Boolean = true,
        isIaca: Boolean = false,
    ) {
        val leafCertificate = certificationTrustPath.first()
        check(leafCertificate.keyUsage.contains(X509KeyUsage.DIGITAL_SIGNATURE)) {
            if (isIaca) {
                "Document Signer certificate is not a signing certificate"
            } else {
                "Certificate is not a signing certificate"
            }
        }

        val certChain = X509CertChain(certificationTrustPath)
        certChain.validate(
            validateAt = atTime,
            requireBasicConstraints = false,
            validateCaValidity = validateCaValidity
        )

        val rootCertificate = certificationTrustPath.last()
        if (isSelfSigned(rootCertificate)) {
            verifySignature(rootCertificate, rootCertificate)
        }

        if (isIaca) {
            // ISO/IEC 18013-5:2021 (and 2nd Edition) clause 12.8.3:
            // Furthermore, the following steps shall be performed for certificates issued by the IACA.
            // — Verify that the countryName element in the subject of the IACA certificate and the countryName
            //   element in the subject of the target certificate issued under the IACA certificate are the same.
            // — Verify that the stateOrProvinceName element in the subject of the IACA certificate and the
            //   stateOrProvinceName element in the subject of the target certificate issued under the IACA
            //   certificate are the same if this element is present in both certificates.
            val iacaCountry = rootCertificate.subject.countryName
            if (iacaCountry != null) {
                val leafCountry = leafCertificate.subject.countryName
                check(iacaCountry == leafCountry) {
                    "Target certificate countryName '$leafCountry' does not match IACA certificate countryName '$iacaCountry'"
                }
            }
            val iacaState = rootCertificate.subject.stateOrProvinceName
            val leafState = leafCertificate.subject.stateOrProvinceName
            if (iacaState != null && leafState != null) {
                check(iacaState == leafState) {
                    "Target certificate stateOrProvinceName '$leafState' does not match IACA certificate stateOrProvinceName '$iacaState'"
                }
            }
        }
    }
}