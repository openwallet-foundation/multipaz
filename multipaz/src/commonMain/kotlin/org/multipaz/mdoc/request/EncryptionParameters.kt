package org.multipaz.mdoc.request

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Parameters to use when requesting to encrypt a document response.
 *
 * @property dataItem a [DataItem] which is a map with keys `recipientPublicKey`, `nonce`,
 *   `recipientCertificates`, and `matchSameDocuments` as defined in ISO/IEC 18013-5 Second Edition
 *   clauses 9.2.4.1 and 11.6.4.
 */
data class EncryptionParameters(
    val dataItem: DataItem
) {
    init {
        val coseKey = dataItem["recipientPublicKey"].asCoseKey
        require(coseKey.keyType == Cose.COSE_KEY_TYPE_EC2.toDataItem()) {
            "EncryptionParameters recipientPublicKey must be an EC2 COSE_Key"
        }
        val yParam = coseKey.labels[Cose.COSE_KEY_PARAM_Y.toCoseLabel]
        require(yParam is Bstr) {
            "EncryptionParameters recipientPublicKey must use uncompressed EC2 coordinates"
        }
        val pubKey = coseKey.ecPublicKey
        require(pubKey.curve in SUPPORTED_CURVES) {
            "EncryptionParameters recipientPublicKey curve must be P-256, P-384, or P-521, got ${pubKey.curve}"
        }
        if (dataItem.hasKey("recipientCertificates")) {
            val chains = dataItem["recipientCertificates"].asArray
            require(chains.isNotEmpty()) {
                "EncryptionParameters recipientCertificates array must not be empty when present"
            }
            chains.forEachIndexed { chainIdx, chainItem ->
                val certs = chainItem.asArray.map {
                    X509Cert(ByteString(it.asBstr))
                }
                require(certs.isNotEmpty()) {
                    "EncryptionParameters recipientCertificates[$chainIdx] chain must not be empty"
                }
                require(certs.first().publicKey == pubKey) {
                    "EncryptionParameters recipientPublicKey does not match leaf certificate in recipientCertificates[$chainIdx]"
                }
            }
        }
        dataItem.getOrNull("nonce")?.asBstr
        dataItem.getOrNull("matchSameDocuments")?.let { matchItem ->
            require(matchItem is Uint && matchItem.value <= Int.MAX_VALUE.toULong()) {
                "EncryptionParameters matchSameDocuments must be a valid DocRequestId (uint): $matchItem"
            }
        }
    }

    /**
     * Validates all certificate chains in [recipientCertificates], if present.
     *
     * Note that this method does not perform X.509 CRL or OCSP revocation checking; the caller is
     * expected to check certificate revocation separately when required.
     *
     * @param atTime the point in time at which to validate certificate validity periods.
     * @throws IllegalArgumentException if any chain is empty or its leaf key does not match [recipientPublicKey].
     * @throws IllegalStateException if any certificate chain fails validation.
     */
    suspend fun validateCertificateChains(atTime: Instant = Clock.System.now()) {
        val pubKey = recipientPublicKey
        recipientCertificates.forEachIndexed { index, chain ->
            require(chain.certificates.isNotEmpty()) {
                "EncryptionParameters recipientCertificates[$index] chain must not be empty"
            }
            require(chain.certificates.first().publicKey == pubKey) {
                "EncryptionParameters recipientPublicKey does not match leaf certificate in recipientCertificates[$index]"
            }
            chain.validate(validateAt = atTime)
        }
    }

    /**
     * The public key to encrypt the response against.
     */
    val recipientPublicKey: EcPublicKey
        get() = dataItem["recipientPublicKey"].asCoseKey.ecPublicKey

    /**
     * Zero or more certificate chains authenticating [recipientPublicKey].
     */
    val recipientCertificates: List<X509CertChain>
        get() = dataItem.getOrNull("recipientCertificates")?.asArray?.map { chainItem ->
            X509CertChain(
                chainItem.asArray.map { certItem ->
                    X509Cert(ByteString(certItem.asBstr))
                }
            )
        } ?: emptyList()

    /**
     * Optional nonce to use.
     */
    val nonce: ByteString?
        get() = dataItem.getOrNull("nonce")?.asBstr?.let { ByteString(it) }

    /**
     * Optional index of another `DocRequest` in `DeviceRequest.docRequests` whose returned documents
     * should be sourced from the same document(s).
     */
    val matchSameDocuments: Int?
        get() = dataItem.getOrNull("matchSameDocuments")?.let { item ->
            require(item is Uint && item.value <= Int.MAX_VALUE.toULong()) {
                "EncryptionParameters matchSameDocuments must be a valid DocRequestId (uint): $item"
            }
            item.value.toInt()
        }

    /**
     * Additional RFU or extension entries in `EncryptionParameters` (`* tstr => RFU`), excluding the
     * reserved keys `recipientPublicKey`, `nonce`, `recipientCertificates`, and `matchSameDocuments`.
     */
    val otherInfo: Map<String, DataItem>
        get() = dataItem.asMap.entries.mapNotNull { (key, value) ->
            if (key is Tstr && key.asTstr !in RESERVED_KEYS) {
                key.asTstr to value
            } else {
                null
            }
        }.toMap()

    companion object {
        private val RESERVED_KEYS = setOf(
            "recipientPublicKey",
            "nonce",
            "recipientCertificates",
            "matchSameDocuments",
        )

        private val SUPPORTED_CURVES = setOf(
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
        )

        /**
         * Creates a new [EncryptionParameters] from values.
         *
         * @param recipientPublicKey the public key to encrypt the response against (must be EC P-256, P-384, or P-521).
         * @param recipientCertificates zero or more certificate chains authenticating [recipientPublicKey].
         * @param nonce optional nonce to use.
         * @param matchSameDocuments optional index of another `DocRequest` whose response should be
         *   sourced from the same document(s).
         * @param otherInfo optional additional string-keyed entries (`* tstr => RFU`).
         * @return a [EncryptionParameters] instance.
         * @throws IllegalArgumentException if any certificate chain is empty, [matchSameDocuments] is
         *   negative, or an [otherInfo] key is blank or reserved.
         */
        @Throws(IllegalArgumentException::class)
        fun fromValues(
            recipientPublicKey: EcPublicKey,
            recipientCertificates: List<X509CertChain> = emptyList(),
            nonce: ByteString? = null,
            matchSameDocuments: Int? = null,
            otherInfo: Map<String, DataItem> = emptyMap(),
        ) = EncryptionParameters(buildCborMap {
            put("recipientPublicKey", recipientPublicKey.toCoseKey().toDataItem())
            nonce?.let {
                put("nonce", it.toByteArray())
            }
            if (recipientCertificates.isNotEmpty()) {
                putCborArray("recipientCertificates") {
                    for (chain in recipientCertificates) {
                        require(chain.certificates.isNotEmpty()) {
                            "EncryptionParameters recipientCertificates chains must not be empty"
                        }
                        addCborArray {
                            for (cert in chain.certificates) {
                                add(cert.toDataItem())
                            }
                        }
                    }
                }
            }
            matchSameDocuments?.let {
                require(it >= 0) {
                    "EncryptionParameters matchSameDocuments must be non-negative, got $it"
                }
                put("matchSameDocuments", it)
            }
            for ((key, value) in otherInfo) {
                require(key.isNotBlank()) {
                    "EncryptionParameters otherInfo key must not be blank"
                }
                require(key !in RESERVED_KEYS) {
                    "Key '$key' is reserved in EncryptionParameters"
                }
                put(key, value)
            }
        })
    }
}