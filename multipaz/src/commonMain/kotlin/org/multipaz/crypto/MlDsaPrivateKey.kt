package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.DerElement
import org.multipaz.asn1.OID
import org.multipaz.asn1.SensitiveDer
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.util.fromBase64UrlBytes
import org.multipaz.util.toBase64Url
import org.multipaz.util.toBase64UrlBytes
import org.multipaz.util.withUnsafeByteArray
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * An ML-DSA (FIPS 204) private key.
 *
 * @param algorithm the ML-DSA algorithm ([Algorithm.ML_DSA_44], [Algorithm.ML_DSA_65], or [Algorithm.ML_DSA_87]).
 * @param encoded the encoded private key bytes (either seed-only or expanded key).
 * @param publicKey the corresponding public key.
 */
@CborSerializationImplemented(schemaId = "")
class MlDsaPrivateKey(
    val algorithm: Algorithm,
    encoded: ByteArray,
    override val publicKey: MlDsaPublicKey
) : PrivateKey() {

    init {
        require(algorithm in listOf(Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87)) {
            "Algorithm $algorithm is not an ML-DSA algorithm"
        }
        require(publicKey.algorithm == algorithm) {
            "Public key algorithm ${publicKey.algorithm} does not match private key algorithm $algorithm"
        }
    }

    private val _encoded: ByteArray = encoded.copyOf()

    private var _isDestroyed: Boolean = false
    override val isDestroyed: Boolean get() = _isDestroyed

    private val disposer = KeyDisposer.register(this) {
        _encoded.secureZero()
    }

    /**
     * Returns a defensive copy of the encoded private key bytes.
     *
     * Callers should zero the returned array using [ByteArray.secureZero] once finished with it.
     *
     * @throws IllegalStateException if this key has already been destroyed.
     */
    val encoded: ByteArray
        get() {
            checkNotDestroyed()
            return _encoded.copyOf()
        }

    override fun duplicate(): MlDsaPrivateKey {
        checkNotDestroyed()
        return MlDsaPrivateKey(algorithm, _encoded, publicKey)
    }

    internal val encodedKeyMaterial: ByteArray
        get() {
            checkNotDestroyed()
            return _encoded
        }

    override fun close() {
        if (!_isDestroyed) {
            _isDestroyed = true
            _encoded.secureZero()
            disposer.dispose()
        }
    }

    override fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem>): CoseKey {
        checkNotDestroyed()
        return CoseKey(
            mapOf(
                Pair(Cose.COSE_KEY_KTY.toCoseLabel, Cose.COSE_KEY_TYPE_AKP.toDataItem()),
                Pair(Cose.COSE_KEY_ALG.toCoseLabel, algorithm.coseAlgorithmIdentifier!!.toDataItem()),
                Pair(Cose.COSE_KEY_PARAM_PUB_KEY.toCoseLabel, publicKey.encoded.toDataItem()),
                Pair(Cose.COSE_KEY_PARAM_PRIV_KEY.toCoseLabel, ByteString(_encoded).toDataItem()),
            ) + additionalLabels
        )
    }

    override fun toJwk(additionalClaims: JsonObject?): JsonObject {
        checkNotDestroyed()
        return buildJsonObject {
            put("kty", "AKP")
            put("alg", algorithm.joseAlgorithmIdentifier!!)
            put("pub", publicKey.encoded.toBase64Url())
            put("priv", _encoded.toBase64UrlBytes())
            if (additionalClaims != null) {
                for ((k, v) in additionalClaims) {
                    put(k, v)
                }
            }
        }
    }

    /**
     * Encodes this private key as a DER-encoded PKCS#8 OneAsymmetricKey sequence.
     *
     * When stored as a 32-byte FIPS 204 seed, the inner `privateKey` field uses the RFC 9881
     * `seed [0] IMPLICIT OCTET STRING` encoding.
     *
     * @return the DER-encoded PKCS#8 private key bytes.
     * @throws IllegalArgumentException if [algorithm] is not a supported ML-DSA algorithm.
     * @throws IllegalStateException if this key has already been destroyed.
     */
    fun toPkcs8(): ByteArray {
        checkNotDestroyed()
        val oid = when (algorithm) {
            Algorithm.ML_DSA_44 -> OID.ML_DSA_44.oid
            Algorithm.ML_DSA_65 -> OID.ML_DSA_65.oid
            Algorithm.ML_DSA_87 -> OID.ML_DSA_87.oid
            else -> throw IllegalArgumentException()
        }
        val innerPrivDer = if (_encoded.size == 32) {
            SensitiveDer.encodeTlv(
                cls = ASN1TagClass.CONTEXT_SPECIFIC,
                enc = ASN1Encoding.PRIMITIVE,
                tag = 0,
                content = _encoded
            )
        } else {
            SensitiveDer.encodeOctetString(_encoded)
        }
        val privOctetDer = try {
            SensitiveDer.encodeOctetString(innerPrivDer)
        } finally {
            innerPrivDer.secureZero()
        }
        return try {
            SensitiveDer.encodeSequence(
                SensitiveDer.encodeInteger(0L),
                SensitiveDer.encodeSequence(SensitiveDer.encodeOid(oid)),
                privOctetDer
            )
        } finally {
            privOctetDer.secureZero()
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    override fun toPem(): String {
        checkNotDestroyed()
        val pkcs8 = toPkcs8()
        return try {
            val sb = StringBuilder()
            sb.append("-----BEGIN PRIVATE KEY-----\n")
            sb.append(Base64.Mime.encode(pkcs8))
            sb.append("\n-----END PRIVATE KEY-----\n")
            sb.toString()
        } finally {
            pkcs8.secureZero()
        }
    }

    /**
     * Encodes this private key as a DER-encoded PKCS#8 OneAsymmetricKey (PrivateKeyInfo) sequence.
     *
     * @return the DER-encoded PKCS#8 PrivateKeyInfo bytes.
     */
    fun toPrivateKeyInfo(): ByteArray = toPkcs8()

    override fun toString(): String = "MlDsaPrivateKey(algorithm=$algorithm, publicKey=$publicKey)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as MlDsaPrivateKey

        if (algorithm != other.algorithm) return false
        if (publicKey != other.publicKey) return false
        if (isDestroyed || other.isDestroyed) {
            return isDestroyed == other.isDestroyed
        }
        return _encoded.contentEquals(other._encoded)
    }

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + publicKey.hashCode()
        if (!isDestroyed) {
            result = 31 * result + _encoded.contentHashCode()
        }
        return result
    }

    companion object {
        /**
         * Decodes a [MlDsaPrivateKey] from PKCS#8 bytes.
         *
         * @param pkcs8Bytes the PKCS#8 encoded bytes.
         * @param publicKey the corresponding public key (must be non-null; `null` throws
         *   [IllegalArgumentException]).
         * @return the decoded [MlDsaPrivateKey].
         * @throws IllegalArgumentException if [pkcs8Bytes] is invalid, uses an unsupported OID,
         *   or [publicKey] is null.
         */
        fun fromPkcs8(pkcs8Bytes: ByteArray, publicKey: MlDsaPublicKey? = null): MlDsaPrivateKey {
            val seq = SensitiveDer.decodeSequence(pkcs8Bytes)
            require(seq.size >= 3) { "Invalid ML-DSA PKCS#8 SEQUENCE" }
            val version = SensitiveDer.parseLong(seq[0])
            require(version == 0L || version == 1L) { "Unsupported PKCS#8 version $version" }
            val algId = SensitiveDer.requireSequence(seq[1])
            require(algId.isNotEmpty()) { "Missing algorithm OID in PKCS#8" }
            val oid = SensitiveDer.parseOid(algId[0])
            val algorithm = when (oid) {
                OID.ML_DSA_44.oid -> Algorithm.ML_DSA_44
                OID.ML_DSA_65.oid -> Algorithm.ML_DSA_65
                OID.ML_DSA_87.oid -> Algorithm.ML_DSA_87
                else -> throw IllegalArgumentException("Unsupported ML-DSA OID: $oid")
            }
            val privOctet = SensitiveDer.requireOctetString(seq[2])
            val (start, end) = extractMlDsaPrivateKeyRange(privOctet)
            val effectivePublicKey = publicKey
                ?: throw IllegalArgumentException("publicKey is required to deserialize ML-DSA private key")
            val keyBytes = pkcs8Bytes.copyOfRange(start, end)
            return try {
                MlDsaPrivateKey(algorithm, keyBytes, effectivePublicKey)
            } finally {
                keyBytes.secureZero()
            }
        }

        private fun extractMlDsaPrivateKeyRange(privOctet: DerElement): Pair<Int, Int> {
            if (privOctet.contentLength == 32) {
                return privOctet.contentOffset to privOctet.contentEnd
            }
            if (privOctet.contentLength == 0) {
                return privOctet.contentOffset to privOctet.contentEnd
            }
            val decoded = try {
                SensitiveDer.decodeWhole(privOctet.buffer, privOctet.contentOffset, privOctet.contentEnd)
            } catch (_: IllegalArgumentException) {
                null
            }
            return when {
                decoded == null -> privOctet.contentOffset to privOctet.contentEnd
                decoded.cls != ASN1TagClass.UNIVERSAL -> {
                    require(decoded.cls == ASN1TagClass.CONTEXT_SPECIFIC && decoded.tag == 0) {
                        "Unsupported ML-DSA private key tag: ${decoded.cls} ${decoded.tag}"
                    }
                    val (start, end) = if (decoded.enc == ASN1Encoding.PRIMITIVE) {
                        decoded.contentOffset to decoded.contentEnd
                    } else {
                        val innerOctet = SensitiveDer.requireOctetString(
                            SensitiveDer.decodeWhole(decoded.buffer, decoded.contentOffset, decoded.contentEnd)
                        )
                        innerOctet.contentOffset to innerOctet.contentEnd
                    }
                    require(end - start == 32) { "Expected 32-byte ML-DSA seed, got ${end - start}" }
                    start to end
                }
                decoded.isSequence -> {
                    val elems = SensitiveDer.requireSequence(decoded)
                    require(elems.size >= 2) { "Invalid ML-DSA 'both' SEQUENCE" }
                    val seedElem = SensitiveDer.requireOctetString(elems[0])
                    require(seedElem.contentLength == 32) {
                        "Expected 32-byte ML-DSA seed in 'both', got ${seedElem.contentLength}"
                    }
                    seedElem.contentOffset to seedElem.contentEnd
                }
                decoded.isOctetString -> decoded.contentOffset to decoded.contentEnd
                else -> privOctet.contentOffset to privOctet.contentEnd
            }
        }

        /**
         * Decodes a [MlDsaPrivateKey] from DER-encoded PrivateKeyInfo bytes.
         *
         * @param pkcs8Bytes the DER-encoded PrivateKeyInfo bytes.
         * @param publicKey the corresponding public key (must be non-null; `null` throws
         *   [IllegalArgumentException]).
         * @return the decoded [MlDsaPrivateKey].
         */
        fun fromPrivateKeyInfo(pkcs8Bytes: ByteArray, publicKey: MlDsaPublicKey? = null): MlDsaPrivateKey =
            fromPkcs8(pkcs8Bytes, publicKey)

        /**
         * Decodes a [MlDsaPrivateKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM-encoded private key string.
         * @param publicKey the corresponding public key (must be non-null; `null` throws
         *   [IllegalArgumentException]).
         * @return the decoded [MlDsaPrivateKey].
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String, publicKey: MlDsaPublicKey? = null): MlDsaPrivateKey {
            val encoded = Base64.Mime.decode(
                pemEncoding
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .trim()
            )
            return try {
                fromPkcs8(encoded, publicKey)
            } finally {
                encoded.secureZero()
            }
        }

        /**
         * Decodes a [MlDsaPrivateKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the decoded [MlDsaPrivateKey].
         * @throws IllegalArgumentException if [coseKey] is not an AKP key, is missing the private
         *   or public key, or has invalid parameters.
         */
        fun fromCoseKey(coseKey: CoseKey): MlDsaPrivateKey {
            require(coseKey.keyType == Cose.COSE_KEY_TYPE_AKP.toDataItem()) {
                "Key type must be AKP (7), got ${coseKey.keyType}"
            }
            val privBytes = coseKey.labels[Cose.COSE_KEY_PARAM_PRIV_KEY.toCoseLabel]?.asBstr
                ?: throw IllegalArgumentException("Missing priv key in COSE Key")
            val pubKey = MlDsaPublicKey.fromCoseKey(coseKey)
            return privBytes.withUnsafeByteArray { MlDsaPrivateKey(pubKey.algorithm, it, pubKey) }
        }

        /**
         * Decodes a [MlDsaPrivateKey] from a JSON Web Key.
         *
         * @param jwk the JSON Web Key.
         * @return the decoded [MlDsaPrivateKey].
         * @throws IllegalArgumentException if [jwk] is invalid or missing required fields such as
         *   `priv`.
         */
        fun fromJwk(jwk: JsonObject): MlDsaPrivateKey {
            val pubKey = MlDsaPublicKey.fromJwk(jwk)
            val privBase64 = jwk["priv"]?.jsonPrimitive?.content
                ?: throw IllegalArgumentException("Missing priv in JWK")
            val privBytes = privBase64.fromBase64UrlBytes()
            return try {
                MlDsaPrivateKey(pubKey.algorithm, privBytes, pubKey)
            } finally {
                privBytes.secureZero()
            }
        }

        /**
         * Decodes a [MlDsaPrivateKey] from a CBOR data item.
         *
         * @param dataItem the CBOR [DataItem] encoding a COSE_Key.
         * @return the decoded [MlDsaPrivateKey].
         */
        fun fromDataItem(dataItem: DataItem): MlDsaPrivateKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
