package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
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
import org.multipaz.util.wrapAsByteStringUnsafe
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

    constructor(
        algorithm: Algorithm,
        encoded: ByteString,
        publicKey: MlDsaPublicKey
    ) : this(algorithm, encoded.toByteArray(), publicKey)

    private val _encoded: ByteArray = encoded.copyOf()

    private var _isDestroyed: Boolean = false
    override val isDestroyed: Boolean get() = _isDestroyed

    private val disposer = KeyDisposer.register(this) {
        _encoded.secureZero()
    }

    val encoded: ByteString
        get() {
            checkNotDestroyed()
            return ByteString(_encoded)
        }

    override fun duplicate(): MlDsaPrivateKey {
        checkNotDestroyed()
        return MlDsaPrivateKey(algorithm, encoded, publicKey)
    }

    internal val encodedKeyMaterial: ByteArray
        get() {
            checkNotDestroyed()
            return _encoded
        }

    init {
        require(algorithm in listOf(Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87)) {
            "Algorithm $algorithm is not an ML-DSA algorithm"
        }
        require(publicKey.algorithm == algorithm) {
            "Public key algorithm ${publicKey.algorithm} does not match private key algorithm $algorithm"
        }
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
     */
    fun toPkcs8(): ByteArray {
        checkNotDestroyed()
        val oid = when (algorithm) {
            Algorithm.ML_DSA_44 -> OID.ML_DSA_44.oid
            Algorithm.ML_DSA_65 -> OID.ML_DSA_65.oid
            Algorithm.ML_DSA_87 -> OID.ML_DSA_87.oid
            else -> throw IllegalArgumentException()
        }
        val privateKeyBytes = if (_encoded.size == 32) {
            ASN1.encode(
                ASN1TaggedObject(
                    cls = ASN1TagClass.CONTEXT_SPECIFIC,
                    enc = ASN1Encoding.PRIMITIVE,
                    tag = 0,
                    content = _encoded.wrapAsByteStringUnsafe()
                )
            )
        } else {
            ASN1.encode(ASN1OctetString(_encoded.wrapAsByteStringUnsafe()))
        }
        return ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(0),
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(oid))),
                    ASN1OctetString(privateKeyBytes)
                )
            )
        ).toByteArray()
    }

    @OptIn(ExperimentalEncodingApi::class)
    override fun toPem(): String {
        checkNotDestroyed()
        val sb = StringBuilder()
        sb.append("-----BEGIN PRIVATE KEY-----\n")
        sb.append(Base64.Mime.encode(toPkcs8()))
        sb.append("\n-----END PRIVATE KEY-----\n")
        return sb.toString()
    }

    /**
     * Encodes this private key as a DER-encoded PKCS#8 OneAsymmetricKey (PrivateKeyInfo) sequence.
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
         * @param publicKey the public key if known, or null if to be reconstructed.
         */
        fun fromPkcs8(pkcs8Bytes: ByteArray, publicKey: MlDsaPublicKey? = null): MlDsaPrivateKey {
            val seq = ASN1.decode(pkcs8Bytes.wrapAsByteStringUnsafe()) as ASN1Sequence
            val algId = seq.elements[1] as ASN1Sequence
            val oid = (algId.elements[0] as ASN1ObjectIdentifier).oid
            val algorithm = when (oid) {
                OID.ML_DSA_44.oid -> Algorithm.ML_DSA_44
                OID.ML_DSA_65.oid -> Algorithm.ML_DSA_65
                OID.ML_DSA_87.oid -> Algorithm.ML_DSA_87
                else -> throw IllegalArgumentException("Unsupported ML-DSA OID: $oid")
            }
            val privKeyOctets = (seq.elements[2] as ASN1OctetString).value
            val keyBytes = extractMlDsaPrivateKeyBytes(privKeyOctets)
            val effectivePublicKey = publicKey
                ?: throw IllegalArgumentException("publicKey is required to deserialize ML-DSA private key")
            return MlDsaPrivateKey(algorithm, keyBytes, effectivePublicKey)
        }

        private fun extractMlDsaPrivateKeyBytes(privKeyField: ByteString): ByteString {
            if (privKeyField.size == 32) {
                return privKeyField
            }
            val decoded = try {
                ASN1.decode(privKeyField)?.takeIf { ASN1.encode(it).size == privKeyField.size }
            } catch (_: IllegalArgumentException) {
                null
            }
            return when (decoded) {
                is ASN1TaggedObject -> {
                    require(decoded.cls == ASN1TagClass.CONTEXT_SPECIFIC && decoded.tag == 0) {
                        "Unsupported ML-DSA private key tag: ${decoded.cls} ${decoded.tag}"
                    }
                    val seed = if (decoded.enc == ASN1Encoding.PRIMITIVE) {
                        decoded.content
                    } else {
                        (ASN1.decode(decoded.content) as ASN1OctetString).value
                    }
                    require(seed.size == 32) { "Expected 32-byte ML-DSA seed, got ${seed.size}" }
                    seed
                }
                is ASN1Sequence -> {
                    require(decoded.elements.size >= 2) { "Invalid ML-DSA 'both' SEQUENCE" }
                    val seed = (decoded.elements[0] as ASN1OctetString).value
                    require(seed.size == 32) { "Expected 32-byte ML-DSA seed in 'both', got ${seed.size}" }
                    seed
                }
                is ASN1OctetString -> decoded.value
                else -> privKeyField
            }
        }

        /**
         * Decodes a [MlDsaPrivateKey] from DER-encoded PrivateKeyInfo bytes.
         */
        fun fromPrivateKeyInfo(pkcs8Bytes: ByteArray, publicKey: MlDsaPublicKey? = null): MlDsaPrivateKey =
            fromPkcs8(pkcs8Bytes, publicKey)

        /**
         * Decodes a [MlDsaPrivateKey] from a PEM encoded string.
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String, publicKey: MlDsaPublicKey? = null): MlDsaPrivateKey {
            val encoded = Base64.Mime.decode(
                pemEncoding
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .trim()
            )
            return fromPkcs8(encoded, publicKey)
        }

        /**
         * Decodes a [MlDsaPrivateKey] from a COSE Key.
         */
        fun fromCoseKey(coseKey: CoseKey): MlDsaPrivateKey {
            require(coseKey.keyType == Cose.COSE_KEY_TYPE_AKP.toDataItem()) {
                "Key type must be AKP (7), got ${coseKey.keyType}"
            }
            val privBytes = coseKey.labels[Cose.COSE_KEY_PARAM_PRIV_KEY.toCoseLabel]?.asBstr
                ?: throw IllegalArgumentException("Missing priv key in COSE Key")
            val pubKey = MlDsaPublicKey.fromCoseKey(coseKey)
            return MlDsaPrivateKey(pubKey.algorithm, privBytes, pubKey)
        }

        /**
         * Decodes a [MlDsaPrivateKey] from a JSON Web Key.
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
         */
        fun fromDataItem(dataItem: DataItem): MlDsaPrivateKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
