package org.multipaz.mdoc.rical

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Uint
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemDateTimeString
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.time.Instant

data class SignedRical(
    val rical: Rical,
    val ricalProviderCertificateChain: X509CertChain,
) {
    /**
     * Generates a RICAL
     *
     * @param signingKey the key used to sign the RICAL. This must match the public key in the leaf
     *    certificate in [ricalProviderCertificateChain].
     * @return the bytes of the CBOR encoded COSE_Sign1 with the rical.
     */
    suspend fun generate(
        signingKey: AsymmetricKey
    ): ByteArray {
        val encodedRical = Cbor.encode(
            buildCborMap {
                put("version", rical.version)
                put("provider", rical.provider)
                put("date", Instant.fromEpochSeconds(rical.date.epochSeconds).toDataItemDateTimeString())
                put("type", rical.type)
                rical.nextUpdate?.let {
                    put("nextUpdate", Instant.fromEpochSeconds(it.epochSeconds).toDataItemDateTimeString())
                }
                put("notAfter", Instant.fromEpochSeconds(rical.notAfter.epochSeconds).toDataItemDateTimeString())
                putCborArray("certificateInfos") {
                    for (certInfo in rical.certificateInfos) {
                        addCborMap {
                            put("certificate", certInfo.certificate.encoded)
                            put("serialNumber", Tagged(
                                Tagged.UNSIGNED_BIGNUM,
                                Bstr(certInfo.serialNumber)
                            ))
                            put("ski", certInfo.ski)
                            certInfo.type?.let { put("type", it) }
                            if (certInfo.trustConstraints.isNotEmpty()) {
                                putCborArray("trustConstraints") {
                                    certInfo.trustConstraints.forEach { trustConstraint ->
                                        addCborMap {
                                            if (trustConstraint.extensions.isNotEmpty()) {
                                                putCborMap("extensions") {
                                                    trustConstraint.extensions.forEach { (extName, extValue) ->
                                                        put(extName, extValue)
                                                    }
                                                }
                                            }
                                            trustConstraint.otherInfo.forEach { (key, value) ->
                                                put(key, value)
                                            }
                                        }
                                    }
                                }
                            }
                            certInfo.name?.let { put("name", it) }
                            certInfo.issuingCountry?.let { put("issuingCountry", it) }
                            certInfo.stateOrProvinceName?.let { put("stateOrProvinceName", it) }
                            certInfo.issuer?.let { put("issuer", it) }
                            certInfo.subject?.let { put("subject", it) }
                            certInfo.notBefore?.let {
                                put("notBefore", Instant.fromEpochSeconds(it.epochSeconds).toDataItemDateTimeString())
                            }
                            certInfo.notAfter?.let {
                                put("notAfter", Instant.fromEpochSeconds(it.epochSeconds).toDataItemDateTimeString())
                            }
                            if (certInfo.extensions.isNotEmpty()) {
                                putCborMap("extensions") {
                                    certInfo.extensions.forEach { (extName, extValue) -> put(extName, extValue) }
                                }
                            }
                        }
                    }
                }
                put("id", rical.id.toDataItem())
                rical.latestRicalUrl?.let { put("latestRicalUrl", it.toDataItem()) }
                if (rical.extensions.isNotEmpty()) {
                    putCborMap("extensions") {
                        rical.extensions.forEach { (extName, extValue) -> put(extName, extValue) }
                    }
                }
            }
        )
        val signature = encodedRical.withUnsafeByteArray { msg ->
            Cose.coseSign1Sign(
                signingKey = signingKey,
                message = msg,
                includeMessageInPayload = true,
                // Note: Unlike the VICAL, the x5chain appears in the protected header (excluding a self-signed root).
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to
                            signingKey.algorithm.coseAlgorithmIdentifier!!.toDataItem(),
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to
                            ricalProviderCertificateChain.toCoseX5Chain(excludeRoot = true)
                ),
                unprotectedHeaders = emptyMap()
            )
        }
        return Cbor.encode(signature.toDataItem()).toByteArray()
    }

    companion object {
        private const val TAG = "SignedRical"

        /**
         * Parses a signed RICAL.
         *
         * This takes a `COSE_Sign1` according to ISO/IEC 18013-5 Second Edition Annex F.
         *
         * This includes checking that the RICAL is signed by the key in the leaf certificate
         * of the X.509 certificate chain and validating the certificate chain structure and signatures
         * (with validity period checks disabled). Trust-anchor verification of the certificate chain
         * is the caller's responsibility.
         *
         * @param encodedSignedRical the encoded CBOR with the COSE_Sign1 described above.
         * @param disableSignatureVerification set to `true` to disable signature verification.
         * @return a [SignedRical] instance.
         * @throws IllegalArgumentException if the passed in signed RICAL is malformed
         * @throws SignatureVerificationException if signature verification failed.
         */
        suspend fun parse(
            encodedSignedRical: ByteArray,
            disableSignatureVerification: Boolean = false
        ): SignedRical {
            val signature = CoseSign1.fromDataItem(Cbor.decode(encodedSignedRical.wrapAsByteStringUnsafe()))
            Cose.validateCriticalHeaders(signature.protectedHeaders, signature.unprotectedHeaders)

            val ricalPayload = signature?.payload
                ?: throw IllegalArgumentException("Unexpected null payload for signed RICAL")

            val certChain = signature.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]?.asX509CertChain
                ?: throw IllegalArgumentException("x5chain not set in protected header")

            val signatureAlgorithm = signature.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]?.asNumber?.toInt()
                ?.let { Algorithm.fromCoseAlgorithmIdentifier(it) }
                ?: throw IllegalArgumentException("Signature Algorithm not set")

            if (!disableSignatureVerification) {
                certChain.validate(validateValidity = false, validateCaValidity = false)
                Cose.coseSign1Check(
                    certChain.certificates.first().publicKey,
                    null,
                    signature,
                    signatureAlgorithm
                )
            }

            val ricalMap = Cbor.decode(ricalPayload)
            val version = ricalMap["version"].asTstr
            val provider = ricalMap["provider"].asTstr
            val date = ricalMap["date"].asDateTimeString
            val type = ricalMap["type"].asTstr
            val nextUpdate = ricalMap.getOrNull("nextUpdate")?.asDateTimeString
            val notAfter = ricalMap.getOrNull("notAfter")?.asDateTimeString
                ?: throw IllegalArgumentException("Missing mandatory 'notAfter' in RICAL")
            val idItem = ricalMap.getOrNull("id")
                ?: throw IllegalArgumentException("Missing mandatory 'id' in RICAL")
            val ricalIssueID = (idItem as? Uint)?.value?.takeIf { it <= Long.MAX_VALUE.toULong() }?.toLong()
                ?: throw IllegalArgumentException("Invalid 'id' in RICAL: must be a non-negative integer fitting in Long")
            val latestRicalUrl = ricalMap.getOrNull("latestRicalUrl")?.asTstr
            val extensions = ricalMap.getOrNull("extensions")?.let {
                it.asMap.entries.associate { (extName, extValue) -> Pair(extName.asTstr, extValue) }
            } ?: emptyMap()

            val certificateInfos = mutableListOf<RicalCertificateInfo>()
            for (certInfo in (ricalMap["certificateInfos"] as CborArray).items) {
                val certBytes = certInfo["certificate"].asBstr
                val certificate = X509Cert(certBytes)
                val serialNumber = SignedVical.parseSerialNumber(certInfo["serialNumber"], TAG)
                val ski = certificate.subjectKeyIdentifier
                    ?: throw IllegalArgumentException("No SKI in certificate")
                val skiInCertInfo = certInfo["ski"].asBstr
                if (ski != skiInCertInfo) {
                    Logger.w(TAG, "For certificate with subject ${certificate.subject.name} the SKI in "
                            + "RICALCertificateInfo (${skiInCertInfo.toHex()}) differs from SKI in X.509 certificate " +
                            "(${ski.toHex()})")
                }
                val extensionsInCertInfo = certInfo.getOrNull("extensions")?.let {
                    it.asMap.entries.associate { (extName, extValue) -> Pair(extName.asTstr, extValue) }
                } ?: emptyMap()
                val trustConstraints = mutableListOf<RicalTrustConstraint>()
                if (certInfo.hasKey("trustConstraints")) {
                    val tcItems = (certInfo["trustConstraints"] as CborArray).items
                    require(tcItems.isNotEmpty()) {
                        "RICAL CertificateInfo trustConstraints array must not be empty when present"
                    }
                    for (trustConstraint in tcItems) {
                        val extensionsInTrustConstraint = trustConstraint.getOrNull("extensions")?.let { extMap ->
                            extMap.asMap.entries.associate { (extName, extValue) ->
                                Pair(extName.asTstr, extValue)
                            }
                        } ?: emptyMap()
                        val otherInfoInTrustConstraint = trustConstraint.asMap.entries
                            .filter { it.key.asTstr != "extensions" }
                            .associate { (key, value) -> Pair(key.asTstr, value) }
                        trustConstraints.add(
                            RicalTrustConstraint(
                                extensions = extensionsInTrustConstraint,
                                otherInfo = otherInfoInTrustConstraint
                            )
                        )
                    }
                }
                certificateInfos.add(RicalCertificateInfo(
                    certificate = certificate,
                    serialNumber = serialNumber,
                    ski = ski,
                    type = certInfo.getOrNull("type")?.asTstr,
                    trustConstraints = trustConstraints,
                    name = certInfo.getOrNull("name")?.asTstr,
                    issuingCountry = certInfo.getOrNull("issuingCountry")?.asTstr,
                    stateOrProvinceName = certInfo.getOrNull("stateOrProvinceName")?.asTstr,
                    issuer = certInfo.getOrNull("issuer")?.asBstr,
                    subject = certInfo.getOrNull("subject")?.asBstr,
                    notBefore = certInfo.getOrNull("notBefore")?.asDateTimeString,
                    notAfter = certInfo.getOrNull("notAfter")?.asDateTimeString,
                    extensions = extensionsInCertInfo
                ))
            }

            val rical = Rical(
                type = type,
                version = version,
                provider = provider,
                date = date,
                nextUpdate = nextUpdate,
                notAfter = notAfter,
                certificateInfos = certificateInfos,
                id = ricalIssueID,
                latestRicalUrl = latestRicalUrl,
                extensions = extensions
            )

            return SignedRical(rical, certChain)
        }
    }
}
