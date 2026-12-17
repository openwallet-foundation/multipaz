package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1BitString
import org.multipaz.asn1.ASN1Boolean
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Null
import org.multipaz.asn1.ASN1Object
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1Set
import org.multipaz.asn1.ASN1String
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.util.withUnsafeByteArray
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Base class for signed X.509 sequences: certificates and CRLs.
 *
 * Signed sequence is an [ASN1Sequence] that contains three elements: TBS sequence,
 * signature algorithm, and signature, where the signature cryptographically signs the bytes of
 * TBS sequence. TBS sequence syntax is determined by the format (certificate and CRL), but in
 * both cases can contain specially-tagged extension object.
 *
 * This class encapsulates the common functionality:
 *  - dealing with the top-level sequence
 *  - signature
 *  - extensions
 */
sealed class X509Signed() {
    /** The DER-encoded bytes of this signed X.509 structure. */
    abstract val encoded: ByteString
    protected abstract val name: String
    protected abstract val extensionTag: Int

    /**
     * Serializes this signed X.509 structure as a CBOR [Bstr] containing [encoded].
     *
     * @return a CBOR [DataItem] encoding [encoded].
     */
    fun toDataItem(): DataItem = Bstr(encoded)

    /**
     * Encode this certificate or CRL in PEM format
     *
     * @return a PEM encoded string.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun toPem(): String {
        val sb = StringBuilder()
        sb.append("-----BEGIN $name-----\n")
        sb.append(encoded.withUnsafeByteArray { Base64.Mime.encode(it) })
        sb.append("\n-----END $name-----\n")
        return sb.toString()
    }

    /**
     * Checks if the certificate or CRL was signed with a given key.
     *
     * Verifies the DER structure, that the outer `signatureAlgorithm` matches the TBS `signature`
     * field, and checks the cryptographic signature over the raw DER-encoded TBS bytes from [encoded].
     *
     * @param publicKey the key to check the signature with.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if the certificate/CRL structure or algorithm is invalid or unsupported.
     */
    suspend fun verify(publicKey: PublicKey) {
        validateStructure()
        when (publicKey) {
            is EcPublicKey -> {
                val ecSignature = when (signatureAlgorithm) {
                    Algorithm.ES256, Algorithm.ESP256, Algorithm.ESB256,
                    Algorithm.ES384, Algorithm.ESP384, Algorithm.ESB384, Algorithm.ESB320,
                    Algorithm.ES512, Algorithm.ESP512, Algorithm.ESB512 -> {
                        EcSignature.fromDerEncoded(publicKey.curve.bitSize, signature)
                    }
                    Algorithm.EDDSA, Algorithm.ED25519, Algorithm.ED448 -> {
                        EcSignature.fromCoseEncoded(signature)
                    }
                    else -> throw IllegalArgumentException("Unsupported algorithm $signatureAlgorithm")
                }
                Crypto.checkSignature(
                    publicKey,
                    tbsCertificate,
                    signatureAlgorithm,
                    ecSignature
                )
            }
            is RsaPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    tbsCertificate,
                    signatureAlgorithm,
                    RsaSignature(signature)
                )
            }
            is MlDsaPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    tbsCertificate,
                    signatureAlgorithm,
                    MlDsaSignature(signature)
                )
            }
            is HybridPublicKey -> {
                Crypto.checkSignature(
                    publicKey,
                    tbsCertificate,
                    signatureAlgorithm,
                    HybridSignature(signature)
                )
            }
            is MlKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with ML-KEM key")
            is HybridKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with hybrid KEM key")
        }
    }

    /**
     * Checks if the certificate or CRL was signed with a given key.
     *
     * @param publicKey the key to check the signature with.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if the certificate/CRL structure or algorithm is invalid or unsupported.
     */
    suspend fun verify(publicKey: EcPublicKey) {
        verify(publicKey as PublicKey)
    }

    protected val parsed: ASN1Sequence by lazy {
        ASN1.decode(encoded)!! as ASN1Sequence
    }

    protected val tbs: ASN1Sequence get() = parsed.elements[0] as ASN1Sequence

    protected abstract val tbsSignatureAlgorithmSeq: ASN1Sequence

    /**
     * The bytes of the TBS sequence from [encoded].
     */
    val tbsCertificate: ByteString by lazy {
        encoded.withUnsafeByteArray { extractRawTbs(it) }
    }

    /**
     * The certificate or CRL signature.
     */
    val signature: ByteString
        get() {
            val bitString = parsed.elements[2] as ASN1BitString
            require(bitString.numUnusedBits == 0) {
                "X.509 signature BIT STRING must have 0 unused bits"
            }
            return bitString.value
        }

    /**
     * The signature algorithm for the CRL as OID string.
     */
    val signatureAlgorithmOid: String
        get() {
            val algorithmIdentifier = parsed.elements[1] as ASN1Sequence
            return (algorithmIdentifier.elements[0] as ASN1ObjectIdentifier).oid
        }

    /**
     * The signature algorithm for the certificate or CRL as [Algorithm].
     *
     * @throws IllegalArgumentException if the OID for the algorithm doesn't correspond with a signature algorithm
     *   value in the [Algorithm] enumeration.
     */
    val signatureAlgorithm: Algorithm
        get() {
            return when (signatureAlgorithmOid) {
                OID.SIGNATURE_ECDSA_SHA256.oid -> Algorithm.ES256
                OID.SIGNATURE_ECDSA_SHA384.oid -> Algorithm.ES384
                OID.SIGNATURE_ECDSA_SHA512.oid -> Algorithm.ES512
                OID.ED25519.oid, OID.ED448.oid -> Algorithm.EDDSA  // ED25519, ED448
                OID.SIGNATURE_RS256.oid -> Algorithm.RS256
                OID.SIGNATURE_RS384.oid -> Algorithm.RS384
                OID.SIGNATURE_RS512.oid -> Algorithm.RS512
                OID.ML_DSA_44.oid -> Algorithm.ML_DSA_44
                OID.ML_DSA_65.oid -> Algorithm.ML_DSA_65
                OID.ML_DSA_87.oid -> Algorithm.ML_DSA_87
                OID.ML_DSA_44_ED25519_SHA512.oid -> Algorithm.ML_DSA_44_ED25519
                OID.ML_DSA_44_ECDSA_P256_SHA256.oid -> Algorithm.ML_DSA_44_ES256
                OID.ML_DSA_65_ECDSA_P256_SHA512.oid -> Algorithm.ML_DSA_65_ES256
                OID.ML_DSA_65_ECDSA_P384_SHA512.oid -> Algorithm.ML_DSA_65_ES384
                OID.ML_DSA_87_ECDSA_P384_SHA512.oid -> Algorithm.ML_DSA_87_ES384
                else -> throw IllegalArgumentException(
                    "Unexpected algorithm OID $signatureAlgorithmOid")
            }
        }

    /**
     * The OIDs for X.509 extensions which are marked as critical.
     */
    val criticalExtensionOIDs: Set<String>
        get() = getExtensionOIDs(true)

    /**
     * The OIDs for X.509 extensions which are not marked as critical.
     */
    val nonCriticalExtensionOIDs: Set<String>
        get() = getExtensionOIDs(false)

    /**
     * Extracts the ASN.1 `SEQUENCE` of X.509 extensions from the TBS structure, if present.
     *
     * @return the decoded [ASN1Sequence] of extensions, or `null` if no extensions block is present.
     * @throws IllegalArgumentException if multiple extension blocks are present or the extensions
     *   block does not decode as an [ASN1Sequence].
     */
    fun getExtensionsSeq(): ASN1Sequence? {
        var found: ASN1Sequence? = null
        for (elem in tbs.elements) {
            if (elem is ASN1TaggedObject &&
                elem.cls == ASN1TagClass.CONTEXT_SPECIFIC &&
                elem.enc == ASN1Encoding.CONSTRUCTED &&
                elem.tag == extensionTag) {
                require(found == null) { "Duplicate X.509 extensions block" }
                found = ASN1.decode(elem.content) as? ASN1Sequence
                    ?: throw IllegalArgumentException("X.509 extensions must be an ASN.1 SEQUENCE")
            }
        }
        return found
    }

    internal open fun validateStructure() {
        val seq = parsed
        require(seq.elements.size == 3) {
            "Expected 3 elements in X.509 signed structure, got ${seq.elements.size}"
        }
        // Force raw TBS slice extraction so header length encodings are validated strictly.
        tbsCertificate
        val outerAlg = seq.elements[1] as? ASN1Sequence
            ?: throw IllegalArgumentException("Invalid outer signatureAlgorithm")
        require(outerAlg == tbsSignatureAlgorithmSeq) {
            "Outer signatureAlgorithm does not match TBS signature algorithm"
        }
        val sigBitString = seq.elements[2] as? ASN1BitString
            ?: throw IllegalArgumentException("Invalid signature BIT STRING")
        require(sigBitString.numUnusedBits == 0) {
            "X.509 signature BIT STRING must have 0 unused bits"
        }
        getExtensionsSeq()?.let { extSeq ->
            for (ext in extSeq.elements) {
                val extEntry = ext as? ASN1Sequence
                    ?: throw IllegalArgumentException("X.509 extension must be an ASN.1 SEQUENCE")
                when (extEntry.elements.size) {
                    2 -> {
                        require(extEntry.elements[0] is ASN1ObjectIdentifier) {
                            "X.509 extension OID must be OBJECT IDENTIFIER"
                        }
                        require(extEntry.elements[1] is ASN1OctetString) {
                            "X.509 extension value must be OCTET STRING"
                        }
                    }
                    3 -> {
                        require(extEntry.elements[0] is ASN1ObjectIdentifier) {
                            "X.509 extension OID must be OBJECT IDENTIFIER"
                        }
                        require(extEntry.elements[1] is ASN1Boolean) {
                            "X.509 extension critical flag must be BOOLEAN"
                        }
                        require(extEntry.elements[2] is ASN1OctetString) {
                            "X.509 extension value must be OCTET STRING"
                        }
                    }
                    else -> throw IllegalArgumentException(
                        "X.509 extension SEQUENCE must have 2 or 3 elements, got ${extEntry.elements.size}"
                    )
                }
            }
        }
    }

    internal fun findDuplicateExtensionOid(): String? {
        val extSeq = getExtensionsSeq() ?: return null
        val seen = mutableSetOf<String>()
        for (ext in extSeq.elements) {
            val oid = ((ext as ASN1Sequence).elements[0] as ASN1ObjectIdentifier).oid
            if (!seen.add(oid)) {
                return oid
            }
        }
        return null
    }

    private fun extractRawTbs(bytes: ByteArray): ByteString {
        val (outerLenOff, outerId) = ASN1.decodeIdentifierOctets(bytes, 0)
        require(
            outerId.cls == ASN1TagClass.UNIVERSAL &&
                outerId.enc == ASN1Encoding.CONSTRUCTED &&
                outerId.tag == ASN1Sequence.TAG_NUMBER
        ) {
            "Expected SEQUENCE for X.509 signed structure"
        }
        val (outerContentOff, outerLen) = ASN1.decodeLength(bytes, outerLenOff)
        val outerRemaining = bytes.size - outerContentOff
        require(outerLen in 0..outerRemaining && outerLen == outerRemaining) {
            "X.509 outer SEQUENCE length does not match encoded size"
        }
        val tbsStart = outerContentOff
        val (tbsLenOff, tbsId) = ASN1.decodeIdentifierOctets(bytes, tbsStart)
        require(
            tbsId.cls == ASN1TagClass.UNIVERSAL &&
                tbsId.enc == ASN1Encoding.CONSTRUCTED &&
                tbsId.tag == ASN1Sequence.TAG_NUMBER
        ) {
            "Expected SEQUENCE for X.509 TBS structure"
        }
        val (tbsContentOff, tbsLen) = ASN1.decodeLength(bytes, tbsLenOff)
        val tbsRemaining = bytes.size - tbsContentOff
        require(tbsLen in 0..tbsRemaining) {
            "X.509 TBS SEQUENCE extends past encoded bytes"
        }
        return ByteString(bytes, tbsStart, tbsContentOff + tbsLen)
    }

    private fun getExtensionOIDs(getCritical: Boolean): Set<String> {
        val extSeq = getExtensionsSeq() ?: return emptySet()
        val ret = mutableSetOf<String>()
        for (ext in extSeq.elements) {
            ext as ASN1Sequence
            val isCritical = if (ext.elements.size == 3) {
                (ext.elements[1] as ASN1Boolean).value
            } else {
                false
            }
            if ((isCritical && getCritical) || (!isCritical && !getCritical)) {
                ret.add((ext.elements[0] as ASN1ObjectIdentifier).oid)
            }
        }
        return ret
    }

    /**
     * Gets the bytes of a X.509 extension.
     *
     * @param oid the OID to get the extension from
     * @return the bytes of the extension or `null` if no such extension exist.
     */
    fun getExtensionValue(oid: String): ByteString? {
        val extSeq = getExtensionsSeq() ?: return null
        for (ext in extSeq.elements) {
            ext as ASN1Sequence
            if ((ext.elements[0] as ASN1ObjectIdentifier).oid == oid) {
                val index = if (ext.elements.size == 3) 2 else 1
                return (ext.elements[index] as ASN1OctetString).value
            }
        }
        return null
    }

    /** The list of decoded extensions information. */
    val extensions: List<X509Extension>
        get() {
            val extSeq = getExtensionsSeq() ?: return emptyList()
            return buildList {
                for (ext in extSeq.elements) {
                    ext as ASN1Sequence
                    val dataField =
                        (ext.elements[(if (ext.elements.size == 3) 2 else 1)] as ASN1OctetString)
                            .value
                    add(
                        X509Extension(
                            oid = (ext.elements[0] as ASN1ObjectIdentifier).oid,
                            isCritical = (ext.elements.size == 3)
                                    && (ext.elements[1] as ASN1Boolean).value,
                            data = dataField
                        )
                    )
                }
            }
        }

    companion object {
        @OptIn(ExperimentalEncodingApi::class)
        internal fun fromPemHelper(pemEncoding: String, name: String): ByteString {
            val beginTag = "-----BEGIN $name-----"
            val endTag = "-----END $name-----"
            val startIndex = pemEncoding.indexOf(beginTag)
            val endIndex = pemEncoding.indexOf(endTag)
            val base64Content = if (startIndex != -1 && endIndex != -1 && endIndex > startIndex) {
                pemEncoding.substring(startIndex + beginTag.length, endIndex)
            } else {
                pemEncoding.lines()
                    .map { it.trim() }
                    .filterNot { it.startsWith("#") }
                    .joinToString("")
                    .replace(beginTag, "")
                    .replace(endTag, "")
            }
            return ByteString(Base64.Mime.decode(base64Content.trim()))
        }

        internal fun parseName(obj: ASN1Sequence): X500Name {
            val components = mutableMapOf<String, ASN1String>()
            for (elem in obj.elements) {
                val dnSet = elem as ASN1Set
                val typeAndValue = dnSet.elements[0] as ASN1Sequence
                val oidObject = typeAndValue.elements[0] as ASN1ObjectIdentifier
                val nameObject = typeAndValue.elements[1] as ASN1String
                components.put(oidObject.oid, nameObject)
            }
            return X500Name(components)
        }

        internal fun versionObject(version: Long): ASN1TaggedObject =
            ASN1TaggedObject(
                ASN1TagClass.CONTEXT_SPECIFIC,
                ASN1Encoding.CONSTRUCTED,
                0,
                ASN1.encode(ASN1Integer(version))
            )
    }
}

/**
 * Base builder class for X509 signed sequences (certificates and CRLs).
 *
 * @param signingKey key that is used to sign the sequence
 * @param issuer the issuer of the certificate or CRL
 */
sealed class X509SignedBuilder<BuilderT: X509SignedBuilder<BuilderT>>(
    val signingKey: AsymmetricKey,
    val issuer: X500Name,
) {
    protected abstract val self: BuilderT
    protected abstract val extensionTag: Int
    private val extensions = mutableMapOf<String, Extension>()

    /**
     * Adds an X.509 extension to the certificate or CRL
     *
     * @param oid the OID for the extension.
     * @param critical the criticality flag.
     * @param value the bytes of the extension
     * @return the builder.
     */
    fun addExtension(oid: String, critical: Boolean, value: ByteString): BuilderT {
        extensions.put(oid, Extension(critical, value))
        return self
    }

    /**
     * Adds an X.509 extension to the certificate or CRL.
     *
     * @param extension a [X509Extension] to add.
     * @return the builder
     */
    fun addExtension(extension: X509Extension): BuilderT {
        extensions.put(extension.oid, Extension(extension.isCritical, extension.data))
        return self
    }


    /**
     * Adds the to-be-signed structure to [tbsList].
     *
     * @param tbsList mutable list receiving the ASN.1 objects that form the TBS structure.
     */
    protected abstract suspend fun buildTbs(tbsList: MutableList<ASN1Object>)

    /**
     * Builds three-element [ASN1Sequence] that contains TBS [ASN1Sequence], signature algorithm
     * and the signature.
     *
     * @return the signed three-element [ASN1Sequence].
     * @throws IllegalArgumentException if [signingKey]'s algorithm is not supported for X.509
     *   signing.
     */
    protected suspend fun buildASN1(): ASN1Sequence {
        val signatureAlgorithmSeq =
            signingKey.algorithm.getSignatureAlgorithmSeq((signingKey.publicKey as? EcPublicKey)?.curve)

        val tbsList = mutableListOf<ASN1Object>()

        buildTbs(tbsList)

        if (extensions.isNotEmpty()) {
            val extensionObjs = mutableListOf<ASN1Object>()
            for ((oid, ext) in extensions) {
                extensionObjs.add(
                    if (ext.critical) {
                        ASN1Sequence(
                            listOf(
                                ASN1ObjectIdentifier(oid),
                                ASN1Boolean(true),
                                ASN1OctetString(ext.value)
                            )
                        )
                    } else {
                        ASN1Sequence(
                            listOf(
                                ASN1ObjectIdentifier(oid),
                                ASN1OctetString(ext.value)
                            )
                        )
                    }
                )
            }
            tbsList.add(ASN1TaggedObject(
                ASN1TagClass.CONTEXT_SPECIFIC,
                ASN1Encoding.CONSTRUCTED,
                extensionTag,
                ASN1.encode(ASN1Sequence(extensionObjs))
            ))
        }

        val tbsCert = ASN1Sequence(tbsList)

        val encodedTbsCert = ASN1.encode(tbsCert)
        val signature = signingKey.sign(encodedTbsCert)
        val encodedSignature = when (signingKey.algorithm) {
            Algorithm.ES256, Algorithm.ESP256, Algorithm.ESB256,
            Algorithm.ES384, Algorithm.ESP384, Algorithm.ESB384, Algorithm.ESB320,
            Algorithm.ES512, Algorithm.ESP512, Algorithm.ESB512 -> signature.toDerEncoded()
            Algorithm.EDDSA, Algorithm.ED25519, Algorithm.ED448 -> signature.toCoseEncoded()
            Algorithm.RS256, Algorithm.RS256_2048, Algorithm.RS256_3072, Algorithm.RS256_4096,
            Algorithm.RS384, Algorithm.RS384_3072, Algorithm.RS384_4096,
            Algorithm.RS512, Algorithm.RS512_4096 -> signature.toDerEncoded()
            Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87,
            Algorithm.ML_DSA_44_ED25519, Algorithm.ML_DSA_44_ES256,
            Algorithm.ML_DSA_65_ES256, Algorithm.ML_DSA_65_ES384,
            Algorithm.ML_DSA_87_ES384 -> signature.toCoseEncoded()
            else -> throw IllegalArgumentException("Unsupported signature algorithm ${signingKey.algorithm}")
        }
        return ASN1Sequence(listOf(
            tbsCert,
            signatureAlgorithmSeq,
            ASN1BitString(0, encodedSignature),
        ))
    }

    private data class Extension(
        val critical: Boolean,
        val value: ByteString
    )

    companion object {
        private const val TAG = "X509SignedBuilder"

        internal fun Algorithm.getSignatureAlgorithmSeq(signingKeyCurve: EcCurve?): ASN1Sequence {
            return when (this) {
                Algorithm.ML_DSA_44 -> ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_44.oid)))
                Algorithm.ML_DSA_65 -> ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_65.oid)))
                Algorithm.ML_DSA_87 -> ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_87.oid)))
                Algorithm.ML_DSA_44_ED25519 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_44_ED25519_SHA512.oid)))
                Algorithm.ML_DSA_44_ES256 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_44_ECDSA_P256_SHA256.oid)))
                Algorithm.ML_DSA_65_ES256 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_65_ECDSA_P256_SHA512.oid)))
                Algorithm.ML_DSA_65_ES384 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_65_ECDSA_P384_SHA512.oid)))
                Algorithm.ML_DSA_87_ES384 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ML_DSA_87_ECDSA_P384_SHA512.oid)))
                Algorithm.RS256, Algorithm.RS256_2048, Algorithm.RS256_3072, Algorithm.RS256_4096 -> ASN1Sequence(listOf(
                    ASN1ObjectIdentifier(OID.SIGNATURE_RS256.oid),
                    ASN1Null()
                ))
                Algorithm.RS384, Algorithm.RS384_3072, Algorithm.RS384_4096 -> ASN1Sequence(listOf(
                    ASN1ObjectIdentifier(OID.SIGNATURE_RS384.oid),
                    ASN1Null()
                ))
                Algorithm.RS512, Algorithm.RS512_4096 -> ASN1Sequence(listOf(
                    ASN1ObjectIdentifier(OID.SIGNATURE_RS512.oid),
                    ASN1Null()
                ))
                Algorithm.ES256, Algorithm.ESP256, Algorithm.ESB256 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier("1.2.840.10045.4.3.2")))
                Algorithm.ES384, Algorithm.ESP384, Algorithm.ESB384, Algorithm.ESB320 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier("1.2.840.10045.4.3.3")))
                Algorithm.ES512, Algorithm.ESP512, Algorithm.ESB512 ->
                    ASN1Sequence(listOf(ASN1ObjectIdentifier("1.2.840.10045.4.3.4")))
                Algorithm.EDDSA, Algorithm.ED25519, Algorithm.ED448 -> {
                    val signatureAlgorithmOid = when (signingKeyCurve) {
                        EcCurve.ED25519 -> "1.3.101.112"
                        EcCurve.ED448 -> "1.3.101.113"
                        else -> throw IllegalArgumentException(
                            "Unsupported curve $signingKeyCurve for $this")
                    }
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(signatureAlgorithmOid)))
                }
                else -> {
                    throw IllegalArgumentException("Unsupported signature algorithm $this")
                }
            }
        }

        internal fun EcCurve.getCurveAlgorithmSeq(): ASN1Sequence {
            val (algOid, paramOid) = when (this) {
                EcCurve.P256 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_P256.oid)
                EcCurve.P384 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_P384.oid)
                EcCurve.P521 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_P521.oid)
                EcCurve.BRAINPOOLP256R1 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_BRAINPOOLP256R1.oid)
                EcCurve.BRAINPOOLP320R1 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_BRAINPOOLP320R1.oid)
                EcCurve.BRAINPOOLP384R1 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_BRAINPOOLP384R1.oid)
                EcCurve.BRAINPOOLP512R1 -> Pair(OID.EC_PUBLIC_KEY.oid, OID.EC_CURVE_BRAINPOOLP512R1.oid)
                EcCurve.X25519 -> Pair(OID.X25519.oid, null)
                EcCurve.X448 -> Pair(OID.X448.oid, null)
                EcCurve.ED25519 -> Pair(OID.ED25519.oid, null)
                EcCurve.ED448 -> Pair(OID.ED448.oid, null)
            }
            if (paramOid != null) {
                return ASN1Sequence(listOf(
                    ASN1ObjectIdentifier(algOid),
                    ASN1ObjectIdentifier(paramOid)
                ))
            }
            return ASN1Sequence(listOf(
                ASN1ObjectIdentifier(algOid),
            ))
        }

        internal fun generateName(name: X500Name): ASN1Sequence {
            val objs = mutableListOf<ASN1Object>()
            for ((oid, value) in name.components) {
                objs.add(
                    ASN1Set(listOf(
                        ASN1Sequence(listOf(
                            ASN1ObjectIdentifier(oid),
                            value
                        ))
                    ))
                )
            }
            return ASN1Sequence(objs)
        }
    }
}

