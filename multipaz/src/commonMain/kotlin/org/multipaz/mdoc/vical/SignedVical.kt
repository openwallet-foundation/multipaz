package org.multipaz.mdoc.vical

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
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
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.time.Instant

/**
 * A signed VICAL according to ISO/IEC 18013-5 Annex C.
 *
 * @property vical the VICAL that is signed.
 * @property vicalProviderCertificateChain the X.509 certificate chain.
 */
data class SignedVical(
    val vical: Vical,
    val vicalProviderCertificateChain: X509CertChain,
) {
    /**
     * Generates a VICAL
     *
     * @param signingKey the key used to sign the VICAL. This must match the public key in the leaf
     *    certificate in `vicalProviderCertificateChain`.
     * @return the bytes of the CBOR encoded COSE_Sign1 with the VICAL.
     */
    suspend fun generate(
        signingKey: AsymmetricKey
    ): ByteArray {
        val encodedVical = Cbor.encode(
            buildCborMap {
                put("version", vical.version)
                put("vicalProvider", vical.vicalProvider)
                put("date", Instant.fromEpochSeconds(vical.date.epochSeconds).toDataItemDateTimeString())
                vical.nextUpdate?.let {
                    put("nextUpdate", Instant.fromEpochSeconds(it.epochSeconds).toDataItemDateTimeString())
                }
                vical.notAfter?.let {
                    put("notAfter", Instant.fromEpochSeconds(it.epochSeconds).toDataItemDateTimeString())
                }
                vical.vicalIssueID?.let { put("vicalIssueID", it.toDataItem()) }
                putCborArray("certificateInfos") {
                    for (certInfo in vical.certificateInfos) {
                        require(certInfo.docTypes.isNotEmpty()) {
                            "VICAL CertificateInfo docType array must not be empty"
                        }
                        require(certInfo.certificateProfiles == null || certInfo.certificateProfiles.isNotEmpty()) {
                            "VICAL CertificateInfo certificateProfile array must not be empty when present"
                        }
                        addCborMap {
                            put("certificate", certInfo.certificate.encoded)
                            put("serialNumber", Tagged(
                                Tagged.UNSIGNED_BIGNUM,
                                Bstr(certInfo.serialNumber)
                            ))
                            put("ski", certInfo.ski)
                            putCborArray("docType") {
                                certInfo.docTypes.forEach { add(it) }
                            }
                            certInfo.certificateProfiles?.let { profiles ->
                                putCborArray("certificateProfile") {
                                    profiles.forEach { add(it) }
                                }
                            }
                            certInfo.issuingAuthority?.let { put("issuingAuthority", it) }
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
                vical.vicalUrl?.let { put("vicalURL", it.toDataItem()) }
                if (vical.extensions.isNotEmpty()) {
                    putCborMap("extensions") {
                        vical.extensions.forEach { (extName, extValue) -> put(extName, extValue) }
                    }
                }
            }
        )
        val signature = encodedVical.withUnsafeByteArray { msg ->
            Cose.coseSign1Sign(
                signingKey = signingKey,
                message = msg,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to
                        signingKey.algorithm.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to
                        vicalProviderCertificateChain.toDataItem()
                )
            )
        }
        return Cbor.encode(signature.toDataItem()).toByteArray()
    }

    companion object {
        private const val TAG = "SignedVical"

        internal fun parseSerialNumber(item: DataItem, logTag: String): ByteString = when (item) {
            is Tagged -> when (item.tagNumber) {
                Tagged.UNSIGNED_BIGNUM -> item.taggedItem.asBstr
                Tagged.NEGATIVE_BIGNUM -> {
                    Logger.w(logTag, "Non-conformant negative bignum (tag 3) for serialNumber")
                    item.taggedItem.asBstr
                }
                else -> throw IllegalArgumentException("Unexpected CBOR tag ${item.tagNumber} for serialNumber")
            }
            is Uint -> {
                if (item.value == 0UL) {
                    ByteString(byteArrayOf(0))
                } else {
                    val bsb = ByteStringBuilder()
                    var shift = 56
                    var started = false
                    while (shift >= 0) {
                        val b = ((item.value shr shift) and 0xffUL).toByte()
                        if (started || b != 0.toByte()) {
                            bsb.append(b)
                            started = true
                        }
                        shift -= 8
                    }
                    bsb.toByteString()
                }
            }
            else -> throw IllegalArgumentException("Unexpected CBOR item for serialNumber: $item")
        }

        /**
         * Parses a signed VICAL.
         *
         * This takes a `COSE_Sign1` according to ISO/IEC 18013-5 Annex C.2.1 VICAL CDDL profile.
         *
         * This includes checking that the VICAL is signed by the key in the leaf certificate
         * of the X.509 certificate chain and validating the certificate chain structure and signatures
         * (with validity period checks disabled). Trust-anchor verification of the certificate chain
         * is the caller's responsibility.
         *
         * @param encodedSignedVical the encoded CBOR with the COSE_Sign1 described above.
         * @param disableSignatureVerification set to `true` to disable signature verification.
         * @return a `SignedVical` instance.
         * @throws IllegalArgumentException if the passed in signed VICAL is malformed
         * @throws SignatureVerificationException if signature verification failed.
         */
        suspend fun parse(
            encodedSignedVical: ByteArray,
            disableSignatureVerification: Boolean = false
        ): SignedVical {
            val signature = CoseSign1.fromDataItem(Cbor.decode(encodedSignedVical.wrapAsByteStringUnsafe()))
            Cose.validateCriticalHeaders(signature.protectedHeaders, signature.unprotectedHeaders)

            val vicalPayload = signature?.payload
                ?: throw IllegalArgumentException("Unexpected null payload for signed VICAL")

            val certChain = signature.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]?.asX509CertChain
                ?: throw IllegalArgumentException("x5chain not set")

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

            val vicalMap = Cbor.decode(vicalPayload)
            val version = vicalMap["version"].asTstr
            val vicalProvider = vicalMap["vicalProvider"].asTstr
            val date = vicalMap["date"].asDateTimeString
            val nextUpdate = vicalMap.getOrNull("nextUpdate")?.asDateTimeString
            val notAfter = vicalMap.getOrNull("notAfter")?.asDateTimeString
            val vicalIssueID = vicalMap.getOrNull("vicalIssueID")?.asNumber
            val vicalUrl = vicalMap.getOrNull("vicalURL")?.asTstr
            val extensions = vicalMap.getOrNull("extensions")?.let {
                it.asMap.entries.associate { (extName, extValue) -> Pair(extName.asTstr, extValue) }
            } ?: emptyMap()

            val certificateInfos = mutableListOf<VicalCertificateInfo>()

            for (certInfo in (vicalMap["certificateInfos"] as CborArray).items) {
                val certBytes = certInfo["certificate"].asBstr
                val certificate = X509Cert(certBytes)
                val serialNumber = parseSerialNumber(certInfo["serialNumber"], TAG)
                val ski = certificate.subjectKeyIdentifier
                    ?: throw IllegalArgumentException("No SKI in certificate")
                val skiInCertInfo = certInfo["ski"].asBstr
                if (ski != skiInCertInfo) {
                    Logger.w(TAG, "For certificate with subject ${certificate.subject.name} the SKI in "
                        + "CertificateInfo (${skiInCertInfo.toHex()}) differs from SKI in X.509 certificate " +
                            "(${ski.toHex()})")
                }
                val docTypes = (certInfo["docType"] as CborArray).items.map { it.asTstr }
                require(docTypes.isNotEmpty()) {
                    "VICAL CertificateInfo docType array must not be empty"
                }
                val certProfiles = certInfo.getOrNull("certificateProfile")?.let {
                    val profiles = (it as CborArray).items.map { item -> item.asTstr }
                    require(profiles.isNotEmpty()) {
                        "VICAL CertificateInfo certificateProfile array must not be empty when present"
                    }
                    profiles
                }
                val extensionsInCertInfo = certInfo.getOrNull("extensions")?.let {
                    it.asMap.entries.associate { (extName, extValue) -> Pair(extName.asTstr, extValue) }
                } ?: emptyMap()
                certificateInfos.add(VicalCertificateInfo(
                    certificate = certificate,
                    docTypes = docTypes,
                    serialNumber = serialNumber,
                    ski = ski,
                    certificateProfiles = certProfiles,
                    issuingAuthority = certInfo.getOrNull("issuingAuthority")?.asTstr,
                    issuingCountry = certInfo.getOrNull("issuingCountry")?.asTstr,
                    stateOrProvinceName = certInfo.getOrNull("stateOrProvinceName")?.asTstr,
                    issuer = certInfo.getOrNull("issuer")?.asBstr,
                    subject = certInfo.getOrNull("subject")?.asBstr,
                    notBefore = certInfo.getOrNull("notBefore")?.asDateTimeString,
                    notAfter = certInfo.getOrNull("notAfter")?.asDateTimeString,
                    extensions = extensionsInCertInfo
                ))
            }

            val vical = Vical(
                version = version,
                vicalProvider = vicalProvider,
                date = date,
                nextUpdate = nextUpdate,
                notAfter = notAfter,
                vicalIssueID = vicalIssueID,
                certificateInfos = certificateInfos,
                vicalUrl = vicalUrl,
                extensions = extensions
            )

            return SignedVical(vical, certChain)
        }
    }
}