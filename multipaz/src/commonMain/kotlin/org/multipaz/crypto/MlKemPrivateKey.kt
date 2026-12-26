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
 * An ML-KEM (FIPS 203) private key.
 *
 * @param algorithm the ML-KEM algorithm ([Algorithm.ML_KEM_512], [Algorithm.ML_KEM_768], or [Algorithm.ML_KEM_1024]).
 * @param encoded the encoded private key bytes (either seed-only or expanded key).
 * @param publicKey the corresponding public key.
 */
@CborSerializationImplemented(schemaId = "")
class MlKemPrivateKey(
    val algorithm: Algorithm,
    encoded: ByteArray,
    override val publicKey: MlKemPublicKey
) : PrivateKey() {

    init {
        val expandedSize = expandedKeySize(algorithm)
        require(encoded.size == SEED_SIZE || encoded.size == expandedSize) {
            "Expected a $SEED_SIZE-byte seed or a $expandedSize-byte expanded key for $algorithm"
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

    override fun duplicate(): MlKemPrivateKey {
        checkNotDestroyed()
        return MlKemPrivateKey(algorithm, _encoded, publicKey)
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
     * Encodes this private key as a PKCS#8 OneAsymmetricKey with the RFC 9935 Section 6
     * `seed` or `expandedKey` choice, depending on the available key material.
     *
     * @return the DER-encoded PKCS#8 private key bytes.
     * @throws IllegalArgumentException if [algorithm] is not a supported ML-KEM algorithm.
     * @throws IllegalStateException if this key has already been destroyed.
     */
    fun toPkcs8(): ByteArray {
        checkNotDestroyed()
        val oid = when (algorithm) {
            Algorithm.ML_KEM_512 -> OID.ML_KEM_512.oid
            Algorithm.ML_KEM_768 -> OID.ML_KEM_768.oid
            Algorithm.ML_KEM_1024 -> OID.ML_KEM_1024.oid
            else -> throw IllegalArgumentException()
        }
        val inner = if (_encoded.size == SEED_SIZE) {
            SensitiveDer.encodeTlv(ASN1TagClass.CONTEXT_SPECIFIC, ASN1Encoding.PRIMITIVE, 0, _encoded)
        } else {
            SensitiveDer.encodeOctetString(_encoded)
        }
        val privOctetDer = try {
            SensitiveDer.encodeOctetString(inner)
        } finally {
            inner.secureZero()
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

    override fun toString(): String = "MlKemPrivateKey(algorithm=$algorithm, publicKey=$publicKey)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as MlKemPrivateKey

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
        private const val SEED_SIZE = 64

        private fun expandedKeySize(algorithm: Algorithm): Int = when (algorithm) {
            Algorithm.ML_KEM_512 -> 1632
            Algorithm.ML_KEM_768 -> 2400
            Algorithm.ML_KEM_1024 -> 3168
            else -> throw IllegalArgumentException("Not an ML-KEM algorithm: $algorithm")
        }

        /**
         * Decodes a [MlKemPrivateKey] from PKCS#8 bytes (RFC 9935 Section 6).
         *
         * For `both`, checks the structure and sizes and retains only the seed. This decoder
         * does not regenerate the expanded key to check it against the seed. Untagged 64-byte
         * seeds written by earlier versions of Multipaz are also accepted.
         *
         * @param pkcs8Bytes the PKCS#8 encoded bytes.
         * @param publicKey the corresponding public key (must be non-null; `null` throws
         *   [IllegalArgumentException]).
         * @return the decoded [MlKemPrivateKey].
         * @throws IllegalArgumentException if [pkcs8Bytes] is invalid, uses an unsupported OID,
         *   or [publicKey] is null.
         */
        fun fromPkcs8(pkcs8Bytes: ByteArray, publicKey: MlKemPublicKey? = null): MlKemPrivateKey {
            val seq = SensitiveDer.decodeSequence(pkcs8Bytes)
            require(seq.size >= 3) { "Invalid ML-KEM PKCS#8 SEQUENCE" }
            val version = SensitiveDer.parseLong(seq[0])
            require(version == 0L || version == 1L) { "Unsupported PKCS#8 version $version" }
            val algId = SensitiveDer.requireSequence(seq[1])
            require(algId.size == 1) { "Expected an ML-KEM algorithm OID without parameters" }
            val oid = SensitiveDer.parseOid(algId[0])
            val algorithm = when (oid) {
                OID.ML_KEM_512.oid -> Algorithm.ML_KEM_512
                OID.ML_KEM_768.oid -> Algorithm.ML_KEM_768
                OID.ML_KEM_1024.oid -> Algorithm.ML_KEM_1024
                else -> throw IllegalArgumentException("Unsupported ML-KEM OID: $oid")
            }
            val privOctet = SensitiveDer.requireOctetString(seq[2])
            val effectivePublicKey = publicKey
                ?: throw IllegalArgumentException("publicKey is required to deserialize ML-KEM private key")
            val privKeyOctets = privateKeyMaterial(privOctet, algorithm).copyContentBytes()
            return try {
                MlKemPrivateKey(algorithm, privKeyOctets, effectivePublicKey)
            } finally {
                privKeyOctets.secureZero()
            }
        }

        private fun privateKeyMaterial(octets: DerElement, algorithm: Algorithm): DerElement {
            // Multipaz 0.102 and 0.103 wrote the raw seed without the inner DER tag.
            if (octets.contentLength == SEED_SIZE) {
                return octets
            }
            val choice = SensitiveDer.decodeWhole(octets.buffer, octets.contentOffset, octets.contentEnd)
            val seed = when {
                choice.isSequence -> {
                    // Read exactly two components without collecting an arbitrary number of children.
                    val first = SensitiveDer.decodeElement(choice.buffer, choice.contentOffset, choice.contentEnd)
                    val second = SensitiveDer.decodeWhole(choice.buffer, first.nextOffset, choice.contentEnd)
                    requireExpandedKey(second, algorithm)
                    SensitiveDer.requireOctetString(first)
                }
                choice.isOctetString -> {
                    requireExpandedKey(choice, algorithm)
                    return choice
                }
                else -> {
                    require(choice.cls == ASN1TagClass.CONTEXT_SPECIFIC &&
                        choice.enc == ASN1Encoding.PRIMITIVE && choice.tag == 0) {
                        "Expected an ML-KEM seed, expanded key or both"
                    }
                    choice
                }
            }
            require(seed.contentLength == SEED_SIZE) { "Invalid ML-KEM seed length" }
            return seed
        }

        private fun requireExpandedKey(element: DerElement, algorithm: Algorithm) {
            require(element.isOctetString && element.contentLength == expandedKeySize(algorithm)) {
                "Invalid expanded key for $algorithm"
            }
        }

        /**
         * Decodes a [MlKemPrivateKey] from DER-encoded PrivateKeyInfo bytes.
         *
         * @param pkcs8Bytes the DER-encoded PrivateKeyInfo bytes.
         * @param publicKey the corresponding public key (must be non-null; `null` throws
         *   [IllegalArgumentException]).
         * @return the decoded [MlKemPrivateKey].
         */
        fun fromPrivateKeyInfo(pkcs8Bytes: ByteArray, publicKey: MlKemPublicKey? = null): MlKemPrivateKey =
            fromPkcs8(pkcs8Bytes, publicKey)

        /**
         * Decodes a [MlKemPrivateKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM-encoded private key string.
         * @param publicKey the corresponding public key (must be non-null; `null` throws
         *   [IllegalArgumentException]).
         * @return the decoded [MlKemPrivateKey].
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String, publicKey: MlKemPublicKey? = null): MlKemPrivateKey {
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
         * Decodes a [MlKemPrivateKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the decoded [MlKemPrivateKey].
         * @throws IllegalArgumentException if [coseKey] is not an AKP key, is missing the private
         *   or public key, or has invalid parameters.
         */
        fun fromCoseKey(coseKey: CoseKey): MlKemPrivateKey {
            require(coseKey.keyType == Cose.COSE_KEY_TYPE_AKP.toDataItem()) {
                "Key type must be AKP (7), got ${coseKey.keyType}"
            }
            val privBytes = coseKey.labels[Cose.COSE_KEY_PARAM_PRIV_KEY.toCoseLabel]?.asBstr
                ?: throw IllegalArgumentException("Missing priv key in COSE Key")
            val pubKey = MlKemPublicKey.fromCoseKey(coseKey)
            return privBytes.withUnsafeByteArray { MlKemPrivateKey(pubKey.algorithm, it, pubKey) }
        }

        /**
         * Decodes a [MlKemPrivateKey] from a JSON Web Key.
         *
         * @param jwk the JSON Web Key.
         * @return the decoded [MlKemPrivateKey].
         * @throws IllegalArgumentException if [jwk] is invalid or missing required fields such as
         *   `priv`.
         */
        fun fromJwk(jwk: JsonObject): MlKemPrivateKey {
            val pubKey = MlKemPublicKey.fromJwk(jwk)
            val privBase64 = jwk["priv"]?.jsonPrimitive?.content
                ?: throw IllegalArgumentException("Missing priv in JWK")
            val privBytes = privBase64.fromBase64UrlBytes()
            return try {
                MlKemPrivateKey(pubKey.algorithm, privBytes, pubKey)
            } finally {
                privBytes.secureZero()
            }
        }

        /**
         * Decodes a [MlKemPrivateKey] from a CBOR data item.
         *
         * @param dataItem the CBOR [DataItem] encoding a COSE_Key.
         * @return the decoded [MlKemPrivateKey].
         */
        fun fromDataItem(dataItem: DataItem): MlKemPrivateKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
