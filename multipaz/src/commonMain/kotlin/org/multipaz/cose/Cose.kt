package org.multipaz.cose

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.HybridSignature
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.RsaSignature
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.sign
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.prompt.Reason
import org.multipaz.securearea.SecureArea

/**
 * COSE support routines.
 *
 * This package includes support for COSE as specified in
 * [RFC 9052](https://datatracker.ietf.org/doc/rfc9052/).
 */
object Cose {

    /**
     * The COSE Key common parameter for the key type (tstr / int).
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-common-parameters
     */
    const val COSE_KEY_KTY: Long = 1

    /**
     * The COSE Key common parameter for the key id (bstr).
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-common-parameters
     */
    const val COSE_KEY_KID: Long = 2

    /**
     * The COSE Key common parameter for the key algorithm (int / tstr).
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-common-parameters
     */
    const val COSE_KEY_ALG: Long = 3

    /**
     * The COSE Key type parameter for the EC curve (int / tstr).
     *
     * Values are from https://www.iana.org/assignments/cose/cose.xhtml#elliptic-curves
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-type-parameters
     */
    const val COSE_KEY_PARAM_CRV: Long = -1

    /**
     * The COSE Key type parameter for the X coordinate (bstr).
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-type-parameters
     */
    const val COSE_KEY_PARAM_X: Long = -2

    /**
     * The COSE Key type parameter for the Y coordinate (bstr / bool).
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-type-parameters
     */
    const val COSE_KEY_PARAM_Y: Long = -3

    /**
     * The COSE Key type parameter for the private key (bstr).
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-type-parameters
     */
    const val COSE_KEY_PARAM_D: Long = -4

    /**
     * The COSE Key Type for OKP.
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-type
     */
    const val COSE_KEY_TYPE_OKP: Long = 1

    /**
     * The COSE Key Type for EC2.
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#key-type
     */
    const val COSE_KEY_TYPE_EC2: Long = 2

    /**
     * The COSE Key Type for RSA.
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_TYPE_RSA: Long = 3

    /**
     * The COSE Key type parameter for RSA modulus n (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_N: Long = -1

    /**
     * The COSE Key type parameter for RSA public exponent e (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_E: Long = -2

    /**
     * The COSE Key type parameter for RSA private exponent d (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_D_RSA: Long = -3

    /**
     * The COSE Key type parameter for RSA prime factor p (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_P: Long = -4

    /**
     * The COSE Key type parameter for RSA prime factor q (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_Q: Long = -5

    /**
     * The COSE Key type parameter for RSA dP (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_DP: Long = -6

    /**
     * The COSE Key type parameter for RSA dQ (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_DQ: Long = -7

    /**
     * The COSE Key type parameter for RSA qInv (bstr).
     *
     * Reference: https://datatracker.ietf.org/doc/html/rfc8230#section-4
     */
    const val COSE_KEY_PARAM_QINV: Long = -8

    /**
     * The COSE Key Type for Algorithm Key Pair (AKP).
     *
     * Reference: RFC 9964 section 4.1
     */
    const val COSE_KEY_TYPE_AKP: Long = 7

    /**
     * The COSE Key type parameter for AKP public key (bstr).
     *
     * Reference: RFC 9964 section 4.1
     */
    const val COSE_KEY_PARAM_PUB_KEY: Long = -1

    /**
     * The COSE Key type parameter for AKP private key (bstr).
     *
     * Reference: RFC 9964 section 4.1
     */
    const val COSE_KEY_PARAM_PRIV_KEY: Long = -2

    /**
     * The COSE label for conveying an algorithm.
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml#header-parameters
     */
    const val COSE_LABEL_ALG = 1L

    /**
     * The COSE label for conveying critical header parameters (`crit`).
     *
     * Reference: RFC 9052 Section 3.1, https://www.iana.org/assignments/cose/cose.xhtml
     */
    const val COSE_LABEL_CRIT: Long = 2L

    /**
     * The COSE label for conveying the token type (tstr or uint) similar to JWT `typ`.
     *
     * Note: this is not the content type of the data in COSE body, instead this this the type of
     * the overall COSE token.
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml
     */
    const val COSE_LABEL_TYP: Long = 16L

    /**
     * The COSE label for conveying the key id (bstr) in the COSE header.
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml
     */
    const val COSE_LABEL_KID: Long = 4L

    /**
     * The COSE label for conveying an X.509 certificate chain.
     *
     * Reference: https://www.iana.org/assignments/cose/cose.xhtml
     */
    const val COSE_LABEL_X5CHAIN = 33L

    /**
     * The COSE label for conveying an X.509 certificate hash (`COSE_CertHash`).
     *
     * Reference: RFC 9360 Section 2, https://www.iana.org/assignments/cose/cose.xhtml
     */
    const val COSE_LABEL_X5T = 34L
    
    private fun sortCoseHeadersDeterministically(
        headers: Map<CoseLabel, DataItem>
    ): Map<CoseLabel, DataItem> {
        if (headers.size <= 1) return headers.toMap()
        val sortedEntries = headers.entries.map { (label, value) ->
            Triple(Cbor.encode(label.toDataItem()), label, value)
        }.sortedWith { a, b ->
            val bytesA = a.first
            val bytesB = b.first
            val minLen = minOf(bytesA.size, bytesB.size)
            var cmp = 0
            for (i in 0 until minLen) {
                val uA = bytesA[i].toInt() and 0xff
                val uB = bytesB[i].toInt() and 0xff
                if (uA != uB) {
                    cmp = uA.compareTo(uB)
                    break
                }
            }
            if (cmp != 0) cmp else bytesA.size.compareTo(bytesB.size)
        }
        return buildMap(sortedEntries.size) {
            for ((_, label, value) in sortedEntries) {
                put(label, value)
            }
        }
    }

    private fun coseBuildToBeSigned(
        encodedProtectedHeaders: ByteArray,
        dataToBeSigned: ByteArray,
    ): ByteArray {
        return Cbor.encode(
            buildCborArray {
                add("Signature1")
                add(encodedProtectedHeaders)

                // We currently don't support Externally Supplied Data (RFC 8152 section 4.3)
                // so external_aad is the empty bstr
                val emptyExternalAad = ByteArray(0)
                add(emptyExternalAad)

                // Next field is the payload, independently of how it's transported (RFC
                // 8152 section 4.4).
                add(dataToBeSigned)
            }
        )
    }

    /**
     * Validates the RFC 9052 Section 3.1 `crit` (Critical Headers) header parameter
     * in a COSE message.
     *
     * @param protectedHeaders the protected header map of the COSE object.
     * @param unprotectedHeaders the unprotected header map of the COSE object.
     * @param supportedCriticalHeaders extension header labels understood and supported
     *   by the recipient (defaults to empty).
     * @throws IllegalArgumentException if `crit` appears in [unprotectedHeaders], is
     *   malformed, lists itself or a label absent from [protectedHeaders], or lists any
     *   unsupported extension header parameter.
     */
    @Throws(IllegalArgumentException::class)
    fun validateCriticalHeaders(
        protectedHeaders: Map<CoseLabel, DataItem>,
        unprotectedHeaders: Map<CoseLabel, DataItem>,
        supportedCriticalHeaders: Set<CoseLabel> = emptySet(),
    ) {
        val critLabel = CoseNumberLabel(COSE_LABEL_CRIT)
        require(critLabel !in unprotectedHeaders) {
            "COSE 'crit' header parameter must not appear in unprotected headers"
        }
        val critElement = protectedHeaders[critLabel] ?: return
        require(critElement is CborArray && critElement.items.isNotEmpty()) {
            "COSE 'crit' header parameter must be a non-empty array"
        }
        val seen = mutableSetOf<CoseLabel>()
        for (item in critElement.items) {
            val label = when (item) {
                is Uint -> {
                    require(item.value <= Long.MAX_VALUE.toULong()) {
                        "COSE 'crit' label out of range"
                    }
                    CoseNumberLabel(item.value.toLong())
                }
                is Nint -> {
                    require(item.value <= Long.MAX_VALUE.toULong()) {
                        "COSE 'crit' label out of range"
                    }
                    CoseNumberLabel(-(item.value.toLong()))
                }
                is Tstr -> CoseTextLabel(item.value)
                else -> throw IllegalArgumentException(
                    "COSE 'crit' header parameter must contain only integer or text string labels"
                )
            }
            require(seen.add(label)) {
                "Duplicate header label '$label' in COSE 'crit' header"
            }
            require(label != critLabel) {
                "COSE 'crit' header parameter must not list itself"
            }
            require(label in protectedHeaders) {
                "Critical header label '$label' is listed in 'crit' but not present in protected headers"
            }
            require(label in supportedCriticalHeaders) {
                "Unsupported critical header label '$label' in COSE 'crit' header"
            }
        }
    }

    private fun encodeProtectedHeaders(protectedHeaders: Map<CoseLabel, DataItem>): ByteArray =
        if (protectedHeaders.isNotEmpty()) {
            Cbor.encode(
                buildCborMap {
                    protectedHeaders.forEach { (label, di) -> put(label.toDataItem(), di) }
                }
            )
        } else {
            byteArrayOf()
        }

    /**
     * Checks a COSE_Sign1 signature.
     *
     * Validates that no invalid or unsupported critical (`crit`, header label `2`) header
     * parameters are present per RFC 9052 Section 3.1 before verifying the signature.
     *
     * @param publicKey the public to check with.
     * @param detachedData detached data, if any.
     * @param signature the COSE_Sign1 object.
     * @param signatureAlgorithm the signature algorithm to use.
     * @throws IllegalArgumentException if not exactly one of `detachedData` and `signature.payload` are non-`null`,
     *   or if the critical (`crit`) header parameter is invalid or unsupported.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        SignatureVerificationException::class,
        CancellationException::class,
    )
    suspend fun coseSign1Check(
        publicKey: PublicKey,
        detachedData: ByteArray?,
        signature: CoseSign1,
        signatureAlgorithm: Algorithm
    ) {
        require(
            (detachedData != null && signature.payload == null) ||
                    (detachedData == null && signature.payload != null)
        )
        validateCriticalHeaders(signature.protectedHeaders, signature.unprotectedHeaders)
        val encodedProtectedHeaders = encodeProtectedHeaders(signature.protectedHeaders)
        val toBeSigned = coseBuildToBeSigned(
            encodedProtectedHeaders = encodedProtectedHeaders,
            dataToBeSigned = detachedData ?: signature.payload!!.toByteArray()
        )
        when (publicKey) {
            is EcPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    toBeSigned,
                    signatureAlgorithm,
                    EcSignature.fromCoseEncoded(signature.signature)
                )
            }
            is RsaPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    toBeSigned,
                    signatureAlgorithm,
                    RsaSignature(signature.signature)
                )
            }
            is MlDsaPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    toBeSigned,
                    signatureAlgorithm,
                    MlDsaSignature(signature.signature)
                )
            }
            is HybridPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    toBeSigned,
                    signatureAlgorithm,
                    HybridSignature(signature.signature)
                )
            }
            is MlKemPublicKey -> {
                throw IllegalArgumentException("Cannot verify signature with ML-KEM key")
            }
            is HybridKemPublicKey -> {
                throw IllegalArgumentException("Cannot verify signature with hybrid KEM key")
            }
        }
    }

    /**
     * Creates a COSE_Sign1 signature.
     *
     * By default, the [Cose.COSE_LABEL_ALG] header is included in the protected header with the
     * algorithm specified in the key. If [protectedHeaders] already contain [Cose.COSE_LABEL_ALG]
     * it will not be replaced.
     *
     * The app can include additional headers, for example if certification is needed, [Cose.COSE_LABEL_X5CHAIN]
     * can be included in either the unprotected or protected header.
     *
     * @param signingKey key to sign with.
     * @param message the data to sign.
     * @param includeMessageInPayload whether to include the message in the COSE_Sign1 payload.
     * @param protectedHeaders the protected headers to include.
     * @param unprotectedHeaders the unprotected headers to include.
     */
    suspend fun coseSign1Sign(
        signingKey: AsymmetricKey,
        message: ByteArray,
        includeMessageInPayload: Boolean,
        protectedHeaders: Map<CoseLabel, DataItem> = mapOf(),
        unprotectedHeaders: Map<CoseLabel, DataItem> = mapOf(),
    ): CoseSign1 {
        val adjustedProtectedHeaders = mutableMapOf<CoseLabel, DataItem>()
        adjustedProtectedHeaders.putAll(protectedHeaders)

        // This is important - our key likely has a fully defined algorithm (e.g. ESP256) but
        // it's likely the receiver doesn't understand this. So downgrade to a non-fully-defined
        // algorithm via EcCurve.defaultSigningAlgorithm (e.g. ES256) unless the caller already
        // explicitly set the algorithm.
        //
        if (!protectedHeaders.containsKey(CoseNumberLabel(COSE_LABEL_ALG))) {
            val signingAlgorithmToConvey = signingKey.algorithm
            check(signingAlgorithmToConvey.coseAlgorithmIdentifier != null) {
                "Key algorithm doesn't have a COSE identifier"
            }
            adjustedProtectedHeaders[CoseNumberLabel(COSE_LABEL_ALG)] =
                signingAlgorithmToConvey.coseAlgorithmIdentifier.toDataItem()
        }

        val sortedProtectedHeaders = sortCoseHeadersDeterministically(adjustedProtectedHeaders)
        val encodedProtectedHeaders = Cbor.encode(
            buildCborMap {
                sortedProtectedHeaders.forEach { (label, di) -> put(label.toDataItem(), di) }
            }
        )
        val toBeSigned = coseBuildToBeSigned(encodedProtectedHeaders, message)
        val signature = signingKey.sign(toBeSigned)

        return CoseSign1(
            protectedHeaders = sortedProtectedHeaders,
            unprotectedHeaders = unprotectedHeaders,
            signature = signature.toCoseEncoded(),
            payload = if (includeMessageInPayload) ByteString(message) else null
        )
    }

    /**
     * Creates a COSE_Sign1 signature.
     *
     * By default, the [Cose.COSE_LABEL_ALG] header is included in the protected header with the non-fully-defined
     * [Algorithm] set of the key. For example for a key with [Algorithm.ESP256], the value [Algorithm.ES256]
     * is included. If [protectedHeaders] already contain [Cose.COSE_LABEL_ALG] it will not be replaced.
     *
     * The app can include additional headers, for example if certification is needed, [Cose.COSE_LABEL_X5CHAIN]
     * can be included in either the unprotected or protected header.
     *
     * This function signs with a key in a Secure Area, for signing with a software-based
     * [PrivateKey], see the other function with the same name but taking a [PrivateKey]
     * instead.
     *
     * This method remains for compatibility. New code should used
     * [AsymmetricKey]-based method instead.
     *
     * @param secureArea the [SecureArea] holding the private key.
     * @param alias the alias for the private key to use to sign with.
     * @param message the data to sign.
     * @param includeMessageInPayload whether to include the message in the COSE_Sign1 payload.
     * @param protectedHeaders the protected headers to include.
     * @param unprotectedHeaders the unprotected headers to include.
     * @param keyUnlockData a [KeyUnlockData] for unlocking the key in the [SecureArea].
     */
    @Deprecated(message = "Use SigningKey-based method instead")
    suspend fun coseSign1Sign(
        secureArea: SecureArea,
        alias: String,
        message: ByteArray,
        includeMessageInPayload: Boolean,
        protectedHeaders: Map<CoseLabel, DataItem>,
        unprotectedHeaders: Map<CoseLabel, DataItem>,
        unlockReason: Reason = Reason.Unspecified
    ): CoseSign1 {
        val adjustedProtectedHeaders = mutableMapOf<CoseLabel, DataItem>()
        adjustedProtectedHeaders.putAll(protectedHeaders)

        // This is important - our key likely has a fully defined algorithm (e.g. ESP256) but
        // it's likely the receiver doesn't understand this. So downgrade to a non-fully-defined
        // algorithm via EcCurve.defaultSigningAlgorithm (e.g. ES256) unless the caller already
        // explicitly set the algorithm.
        //
        if (!protectedHeaders.containsKey(CoseNumberLabel(COSE_LABEL_ALG))) {
            val keyInfo = secureArea.getKeyInfo(alias)
            val signingAlgorithmToConvey = keyInfo.algorithm.curve?.defaultSigningAlgorithm ?: keyInfo.algorithm
            check(signingAlgorithmToConvey.coseAlgorithmIdentifier != null) {
                "Key algorithm doesn't have a COSE identifier"
            }
            adjustedProtectedHeaders[CoseNumberLabel(COSE_LABEL_ALG)] =
                signingAlgorithmToConvey.coseAlgorithmIdentifier.toDataItem()
        }

        val sortedProtectedHeaders = sortCoseHeadersDeterministically(adjustedProtectedHeaders)
        val encodedProtectedHeaders = Cbor.encode(
            buildCborMap {
                sortedProtectedHeaders.forEach { (label, di) -> put(label.toDataItem(), di) }
            }
        )
        val toBeSigned = coseBuildToBeSigned(encodedProtectedHeaders, message)
        val signature = secureArea.sign(alias, toBeSigned, unlockReason)

        return CoseSign1(
            protectedHeaders = sortedProtectedHeaders,
            unprotectedHeaders = unprotectedHeaders,
            signature = signature.toCoseEncoded(),
            payload = if (includeMessageInPayload) ByteString(message) else null
        )
    }

    /**
     * Creates a COSE_Sign1 signature.
     *
     * By default, no headers are added. Applications likely want to include [Cose.COSE_LABEL_ALG]
     * in the protected header and if certification is needed, [Cose.COSE_LABEL_X5CHAIN] in
     * either the unprotected or protected header.
     *
     * This function signs with a software-based [PrivateKey], for using a key in a
     * Secure Area see the other function with the same name but taking a [SecureArea]
     * and alias.
     *
     * This method remains for compatibility. New code should used
     * [AsymmetricKey]-based method instead.
     *
     * @param key the private key to sign with.
     * @param dataToSign the data to sign.
     * @param includeDataInPayload whether to include the message in the COSE_Sign1 payload.
     * @param signatureAlgorithm the signature algorithm to use.
     * @param protectedHeaders the protected headers to include.
     * @param unprotectedHeaders the unprotected headers to include.
     */
    @Deprecated(message = "Use SigningKey-based method instead")
    suspend fun coseSign1Sign(
        key: PrivateKey,
        dataToSign: ByteArray,
        includeDataInPayload: Boolean,
        signatureAlgorithm: Algorithm,
        protectedHeaders: Map<CoseLabel, DataItem>,
        unprotectedHeaders: Map<CoseLabel, DataItem>
    ): CoseSign1 {
        val sortedProtectedHeaders = sortCoseHeadersDeterministically(protectedHeaders)
        val encodedProtectedHeaders = if (sortedProtectedHeaders.isNotEmpty()) {
            Cbor.encode(
                buildCborMap {
                    sortedProtectedHeaders.forEach { (label, di) -> put(label.toDataItem(), di) }
                }
            )
        } else {
            byteArrayOf()
        }
        val toBeSigned = coseBuildToBeSigned(encodedProtectedHeaders, dataToSign)
        val signature = Crypto.sign(key, signatureAlgorithm, toBeSigned)

        return CoseSign1(
            protectedHeaders = sortedProtectedHeaders,
            unprotectedHeaders = unprotectedHeaders,
            signature = signature.toCoseEncoded(),
            payload = if (includeDataInPayload) ByteString(dataToSign) else null
        )
    }

    /**
     * Creates a COSE_Mac0 message authentication code.
     *
     * By default, no headers are added. Applications likely want to include [Cose.COSE_LABEL_ALG]
     * in the protected header.
     *
     * @param algorithm the algorithm to use, e.g. [Algorithm.HMAC_SHA256].
     * @param key the symmetric key to use.
     * @param message the message.
     * @param includeMessageInPayload whether to include the message in the payload.
     * @param protectedHeaders the protected headers to include.
     * @param unprotectedHeaders the unprotected headers to include.
     */
    suspend fun coseMac0(
        algorithm: Algorithm,
        key: SecretKey,
        message: ByteArray,
        includeMessageInPayload: Boolean,
        protectedHeaders: Map<CoseLabel, DataItem>,
        unprotectedHeaders: Map<CoseLabel, DataItem>,
    ): CoseMac0 {
        val encodedProtectedHeaders = encodeProtectedHeaders(protectedHeaders)
        val toBeMACed = coseBuildToBeMACed(encodedProtectedHeaders, message)
        val mac = Crypto.mac(algorithm, key, toBeMACed)
        return CoseMac0(
            protectedHeaders = protectedHeaders,
            unprotectedHeaders = unprotectedHeaders,
            tag = mac.wrapAsByteStringUnsafe(),
            payload = if (includeMessageInPayload) ByteString(message) else null
        )
    }

    /**
     * Checks a COSE_Mac0 message authentication code.
     *
     * Validates that no invalid or unsupported critical (`crit`, header label `2`) header
     * parameters are present per RFC 9052 Section 3.1 before verifying the MAC tag over the
     * MAC_structure built from [mac]'s protected headers and payload.
     *
     * @param algorithm the MAC algorithm to use, e.g. [Algorithm.HMAC_SHA256].
     * @param key the symmetric key to use.
     * @param detachedData detached data, if any.
     * @param mac the [CoseMac0] object.
     * @throws IllegalArgumentException if not exactly one of `detachedData` and `mac.payload` are
     *   non-`null`, or if the critical (`crit`) header parameter is invalid or unsupported.
     * @throws SignatureVerificationException if the MAC tag verification fails.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        SignatureVerificationException::class,
        CancellationException::class,
    )
    suspend fun coseMac0Check(
        algorithm: Algorithm,
        key: SecretKey,
        detachedData: ByteArray?,
        mac: CoseMac0,
    ) {
        require(
            (detachedData != null && mac.payload == null) ||
                (detachedData == null && mac.payload != null)
        )
        validateCriticalHeaders(mac.protectedHeaders, mac.unprotectedHeaders)
        val encodedProtectedHeaders = encodeProtectedHeaders(mac.protectedHeaders)
        val toBeMACed = coseBuildToBeMACed(
            encodedProtectedHeaders = encodedProtectedHeaders,
            data = detachedData ?: mac.payload!!.toByteArray(),
        )
        val expectedTag = Crypto.mac(algorithm, key, toBeMACed)
        val tagMatches = mac.tag.withUnsafeByteArray { tagArr ->
            constantTimeEquals(expectedTag, tagArr)
        }
        if (!tagMatches) {
            throw SignatureVerificationException("COSE_Mac0 tag verification failed")
        }
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) {
            return false
        }
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    private fun coseBuildToBeMACed(
        encodedProtectedHeaders: ByteArray,
        data: ByteArray,
    ): ByteArray {
        return Cbor.encode(
            buildCborArray {
                add("MAC0")
                add(encodedProtectedHeaders)
                // We currently don't support Externally Supplied Data (RFC 8152 section 4.3)
                // so external_aad is the empty bstr
                val emptyExternalAad = ByteArray(0)
                add(emptyExternalAad)
                add(data)
            }
        )
    }
}