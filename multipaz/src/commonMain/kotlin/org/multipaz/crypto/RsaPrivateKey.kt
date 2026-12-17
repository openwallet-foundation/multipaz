package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.OID
import org.multipaz.asn1.SensitiveDer
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromBase64UrlBytes
import org.multipaz.util.toBase64Url
import org.multipaz.util.toBase64UrlBytes
import org.multipaz.util.withUnsafeByteArray
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * An RSA Private Key.
 *
 * @param publicKey the corresponding public key.
 * @param privateExponent the private exponent (d) as an unsigned big-endian byte array.
 * @param p the first prime factor (optional).
 * @param q the second prime factor (optional).
 * @param dp the first factor CRT exponent d mod (p-1) (optional).
 * @param dq the second factor CRT exponent d mod (q-1) (optional).
 * @param qInv the CRT coefficient (inverse of q) mod p (optional).
 */
@CborSerializationImplemented(schemaId = "")
class RsaPrivateKey(
    override val publicKey: RsaPublicKey,
    privateExponent: ByteArray,
    p: ByteArray? = null,
    q: ByteArray? = null,
    dp: ByteArray? = null,
    dq: ByteArray? = null,
    qInv: ByteArray? = null
) : PrivateKey() {

    private val _privateExponent: ByteArray = privateExponent.copyOf()
    private val _p: ByteArray? = p?.copyOf()
    private val _q: ByteArray? = q?.copyOf()
    private val _dp: ByteArray? = dp?.copyOf()
    private val _dq: ByteArray? = dq?.copyOf()
    private val _qInv: ByteArray? = qInv?.copyOf()

    private var _isDestroyed: Boolean = false
    override val isDestroyed: Boolean get() = _isDestroyed

    private val disposer = KeyDisposer.register(this) {
        _privateExponent.secureZero()
        _p?.secureZero()
        _q?.secureZero()
        _dp?.secureZero()
        _dq?.secureZero()
        _qInv?.secureZero()
    }

    val privateExponent: ByteArray
        get() {
            checkNotDestroyed()
            return _privateExponent
        }

    val p: ByteArray?
        get() {
            checkNotDestroyed()
            return _p
        }

    val q: ByteArray?
        get() {
            checkNotDestroyed()
            return _q
        }

    val dp: ByteArray?
        get() {
            checkNotDestroyed()
            return _dp
        }

    val dq: ByteArray?
        get() {
            checkNotDestroyed()
            return _dq
        }

    val qInv: ByteArray?
        get() {
            checkNotDestroyed()
            return _qInv
        }

    constructor(
        modulus: ByteString,
        publicExponent: ByteString,
        privateExponent: ByteArray,
        p: ByteArray? = null,
        q: ByteArray? = null,
        dp: ByteArray? = null,
        dq: ByteArray? = null,
        qInv: ByteArray? = null
    ) : this(
        publicKey = RsaPublicKey(modulus, publicExponent),
        privateExponent = privateExponent,
        p = p,
        q = q,
        dp = dp,
        dq = dq,
        qInv = qInv
    )

    override fun close() {
        if (!_isDestroyed) {
            _isDestroyed = true
            _privateExponent.secureZero()
            _p?.secureZero()
            _q?.secureZero()
            _dp?.secureZero()
            _dq?.secureZero()
            _qInv?.secureZero()
            disposer.dispose()
        }
    }

    /**
     * The modulus (n) of the public key as an unsigned big-endian byte string.
     */
    val modulus: ByteString get() = publicKey.modulus

    /**
     * The public exponent (e) of the public key as an unsigned big-endian byte string.
     */
    val publicExponent: ByteString get() = publicKey.publicExponent

    /**
     * The private exponent (d) as an unsigned big-endian byte array.
     */
    val d: ByteArray get() = privateExponent

    override fun duplicate(): RsaPrivateKey {
        checkNotDestroyed()
        return RsaPrivateKey(publicKey, privateExponent, p, q, dp, dq, qInv)
    }

    override fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem>): CoseKey {
        checkNotDestroyed()
        val labels = mutableMapOf<CoseLabel, DataItem>(
            Cose.COSE_KEY_KTY.toCoseLabel to Cose.COSE_KEY_TYPE_RSA.toDataItem(),
            Cose.COSE_KEY_PARAM_N.toCoseLabel to modulus.toDataItem(),
            Cose.COSE_KEY_PARAM_E.toCoseLabel to publicExponent.toDataItem(),
            Cose.COSE_KEY_PARAM_D_RSA.toCoseLabel to ByteString(privateExponent).toDataItem()
        )
        p?.let { labels[Cose.COSE_KEY_PARAM_P.toCoseLabel] = ByteString(it).toDataItem() }
        q?.let { labels[Cose.COSE_KEY_PARAM_Q.toCoseLabel] = ByteString(it).toDataItem() }
        dp?.let { labels[Cose.COSE_KEY_PARAM_DP.toCoseLabel] = ByteString(it).toDataItem() }
        dq?.let { labels[Cose.COSE_KEY_PARAM_DQ.toCoseLabel] = ByteString(it).toDataItem() }
        qInv?.let { labels[Cose.COSE_KEY_PARAM_QINV.toCoseLabel] = ByteString(it).toDataItem() }
        for ((k, v) in additionalLabels) {
            labels[k] = v
        }
        return CoseKey(labels)
    }

    override fun toJwk(additionalClaims: JsonObject?): JsonObject {
        checkNotDestroyed()
        return buildJsonObject {
            put("kty", "RSA")
            put("n", modulus.toBase64Url())
            put("e", publicExponent.toBase64Url())
            put("d", privateExponent.toBase64UrlBytes())
            p?.let { put("p", it.toBase64UrlBytes()) }
            q?.let { put("q", it.toBase64UrlBytes()) }
            dp?.let { put("dp", it.toBase64UrlBytes()) }
            dq?.let { put("dq", it.toBase64UrlBytes()) }
            qInv?.let { put("qi", it.toBase64UrlBytes()) }
            if (additionalClaims != null) {
                for ((k, v) in additionalClaims) {
                    put(k, v)
                }
            }
        }
    }

    /**
     * Encode this private key as a DER-encoded PKCS#1 RSAPrivateKey sequence.
     * Requires CRT parameters to be present.
     *
     * @return the DER-encoded PKCS#1 RSAPrivateKey bytes.
     * @throws IllegalStateException if any CRT parameter (`p`, `q`, `dp`, `dq`, or `qInv`) is
     *   missing, or if this key has already been destroyed.
     */
    fun toPkcs1(): ByteArray {
        checkNotDestroyed()
        val prime1 = p ?: throw IllegalStateException("CRT parameter 'p' is required for PKCS#1 encoding")
        val prime2 = q ?: throw IllegalStateException("CRT parameter 'q' is required for PKCS#1 encoding")
        val exp1 = dp ?: throw IllegalStateException("CRT parameter 'dp' is required for PKCS#1 encoding")
        val exp2 = dq ?: throw IllegalStateException("CRT parameter 'dq' is required for PKCS#1 encoding")
        val coeff = qInv ?: throw IllegalStateException("CRT parameter 'qInv' is required for PKCS#1 encoding")

        var dDer: ByteArray? = null
        var pDer: ByteArray? = null
        var qDer: ByteArray? = null
        var dpDer: ByteArray? = null
        var dqDer: ByteArray? = null
        var qInvDer: ByteArray? = null
        return try {
            dDer = SensitiveDer.encodePositiveInteger(privateExponent)
            pDer = SensitiveDer.encodePositiveInteger(prime1)
            qDer = SensitiveDer.encodePositiveInteger(prime2)
            dpDer = SensitiveDer.encodePositiveInteger(exp1)
            dqDer = SensitiveDer.encodePositiveInteger(exp2)
            qInvDer = SensitiveDer.encodePositiveInteger(coeff)
            SensitiveDer.encodeSequence(
                SensitiveDer.encodeInteger(0L),
                SensitiveDer.encodePositiveInteger(modulus),
                SensitiveDer.encodePositiveInteger(publicExponent),
                dDer,
                pDer,
                qDer,
                dpDer,
                dqDer,
                qInvDer
            )
        } finally {
            dDer?.secureZero()
            pDer?.secureZero()
            qDer?.secureZero()
            dpDer?.secureZero()
            dqDer?.secureZero()
            qInvDer?.secureZero()
        }
    }

    /**
     * Encode this private key as a DER-encoded PKCS#8 PrivateKeyInfo sequence.
     *
     * @return the DER-encoded PKCS#8 PrivateKeyInfo bytes.
     */
    fun toPrivateKeyInfo(): ByteArray {
        checkNotDestroyed()
        val pkcs1 = toPkcs1()
        val pkcs1OctetDer = try {
            SensitiveDer.encodeOctetString(pkcs1)
        } finally {
            pkcs1.secureZero()
        }
        return try {
            SensitiveDer.encodeSequence(
                SensitiveDer.encodeInteger(0L),
                SensitiveDer.encodeSequence(
                    SensitiveDer.encodeOid(OID.RSA_ENCRYPTION.oid),
                    SensitiveDer.encodeNull()
                ),
                pkcs1OctetDer
            )
        } finally {
            pkcs1OctetDer.secureZero()
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    override fun toPem(): String {
        checkNotDestroyed()
        val der = toPrivateKeyInfo()
        return try {
            val sb = StringBuilder()
            sb.append("-----BEGIN PRIVATE KEY-----\n")
            sb.append(Base64.Mime.encode(der))
            sb.append("\n-----END PRIVATE KEY-----\n")
            sb.toString()
        } finally {
            der.secureZero()
        }
    }

    override fun toString(): String = "RsaPrivateKey(publicKey=$publicKey)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as RsaPrivateKey

        if (publicKey != other.publicKey) return false
        if (isDestroyed || other.isDestroyed) {
            return isDestroyed == other.isDestroyed
        }
        if (!privateExponent.contentEquals(other.privateExponent)) return false
        if (p != null) {
            if (other.p == null || !p.contentEquals(other.p)) return false
        } else if (other.p != null) return false

        if (q != null) {
            if (other.q == null || !q.contentEquals(other.q)) return false
        } else if (other.q != null) return false

        return true
    }

    override fun hashCode(): Int {
        var result = publicKey.hashCode()
        if (!isDestroyed) {
            result = 31 * result + privateExponent.contentHashCode()
            result = 31 * result + (p?.contentHashCode() ?: 0)
            result = 31 * result + (q?.contentHashCode() ?: 0)
        }
        return result
    }


    companion object {
        /**
         * Parses an RSA private key from a DER-encoded PKCS#1 `RSAPrivateKey` sequence.
         *
         * @param derEncoding the DER-encoded bytes.
         * @param publicKey optional known [RsaPublicKey].
         * @return the parsed [RsaPrivateKey].
         */
        fun fromPkcs1(derEncoding: ByteArray, publicKey: RsaPublicKey? = null): RsaPrivateKey =
            fromPkcs1Range(derEncoding, 0, derEncoding.size, publicKey)

        private fun fromPkcs1Range(
            derEncoding: ByteArray,
            start: Int,
            end: Int,
            publicKey: RsaPublicKey? = null
        ): RsaPrivateKey {
            val seq = SensitiveDer.decodeSequence(derEncoding, start, end)
            require(seq.size >= 4) { "Invalid RSAPrivateKey SEQUENCE" }
            val version = SensitiveDer.parseLong(seq[0])
            require(version == 0L) { "Unsupported RSAPrivateKey version $version" }
            val n = SensitiveDer.parsePublicUnsignedIntegerByteString(seq[1])
            val e = SensitiveDer.parsePublicUnsignedIntegerByteString(seq[2])

            var d: ByteArray? = null
            var p: ByteArray? = null
            var q: ByteArray? = null
            var dp: ByteArray? = null
            var dq: ByteArray? = null
            var qInv: ByteArray? = null
            return try {
                d = SensitiveDer.parseUnsignedIntegerBytes(seq[3])
                if (seq.size > 4) p = SensitiveDer.parseUnsignedIntegerBytes(seq[4])
                if (seq.size > 5) q = SensitiveDer.parseUnsignedIntegerBytes(seq[5])
                if (seq.size > 6) dp = SensitiveDer.parseUnsignedIntegerBytes(seq[6])
                if (seq.size > 7) dq = SensitiveDer.parseUnsignedIntegerBytes(seq[7])
                if (seq.size > 8) qInv = SensitiveDer.parseUnsignedIntegerBytes(seq[8])

                val pub = publicKey ?: RsaPublicKey(n, e)
                RsaPrivateKey(pub, d, p, q, dp, dq, qInv)
            } finally {
                d?.secureZero()
                p?.secureZero()
                q?.secureZero()
                dp?.secureZero()
                dq?.secureZero()
                qInv?.secureZero()
            }
        }

        /**
         * Parses an RSA private key from a DER-encoded PKCS#8 `PrivateKeyInfo` sequence.
         *
         * @param derEncoding the DER-encoded bytes.
         * @param publicKey optional known [RsaPublicKey].
         * @return the parsed [RsaPrivateKey].
         */
        fun fromPrivateKeyInfo(derEncoding: ByteArray, publicKey: RsaPublicKey? = null): RsaPrivateKey {
            val seq = SensitiveDer.decodeSequence(derEncoding)
            require(seq.size >= 3) { "Invalid PrivateKeyInfo SEQUENCE" }
            val version = SensitiveDer.parseLong(seq[0])
            require(version == 0L) { "Unsupported PrivateKeyInfo version $version" }
            val algorithmIdentifier = SensitiveDer.requireSequence(seq[1])
            require(algorithmIdentifier.isNotEmpty()) { "Missing algorithm OID in PrivateKeyInfo" }
            val algorithmOid = SensitiveDer.parseOid(algorithmIdentifier[0])
            require(algorithmOid == OID.RSA_ENCRYPTION.oid) {
                "Expected algorithm OID ${OID.RSA_ENCRYPTION.oid} but found $algorithmOid"
            }
            val privOctet = SensitiveDer.requireOctetString(seq[2])
            return fromPkcs1Range(derEncoding, privOctet.contentOffset, privOctet.contentEnd, publicKey)
        }

        /**
         * Parses an RSA private key from a PEM-encoded string (either PKCS#1 or PKCS#8).
         *
         * @param pemEncoding the PEM-encoded string.
         * @param publicKey optional known [RsaPublicKey].
         * @return the parsed [RsaPrivateKey].
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String, publicKey: RsaPublicKey? = null): RsaPrivateKey {
            if (pemEncoding.contains("-----BEGIN RSA PRIVATE KEY-----")) {
                val encoded = Base64.Mime.decode(
                    pemEncoding
                        .replace("-----BEGIN RSA PRIVATE KEY-----", "")
                        .replace("-----END RSA PRIVATE KEY-----", "")
                        .trim()
                )
                return try {
                    fromPkcs1(encoded, publicKey)
                } finally {
                    encoded.secureZero()
                }
            }
            val encoded = Base64.Mime.decode(
                pemEncoding
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .trim()
            )
            return try {
                fromPrivateKeyInfo(encoded, publicKey)
            } finally {
                encoded.secureZero()
            }
        }

        /**
         * Parses an RSA private key from a [CoseKey].
         *
         * @param coseKey the COSE_Key with RSA parameters.
         * @return the parsed [RsaPrivateKey].
         */
        fun fromCoseKey(coseKey: CoseKey): RsaPrivateKey {
            require(coseKey.keyType == Cose.COSE_KEY_TYPE_RSA.toDataItem()) {
                "Expected RSA key type in COSE Key"
            }
            val n = coseKey.labels[Cose.COSE_KEY_PARAM_N.toCoseLabel]!!.asBstr
            val e = coseKey.labels[Cose.COSE_KEY_PARAM_E.toCoseLabel]!!.asBstr
            val d = coseKey.labels[Cose.COSE_KEY_PARAM_D_RSA.toCoseLabel]!!.asBstr.toByteArray()
            val p = coseKey.labels[Cose.COSE_KEY_PARAM_P.toCoseLabel]?.asBstr?.toByteArray()
            val q = coseKey.labels[Cose.COSE_KEY_PARAM_Q.toCoseLabel]?.asBstr?.toByteArray()
            val dp = coseKey.labels[Cose.COSE_KEY_PARAM_DP.toCoseLabel]?.asBstr?.toByteArray()
            val dq = coseKey.labels[Cose.COSE_KEY_PARAM_DQ.toCoseLabel]?.asBstr?.toByteArray()
            val qInv = coseKey.labels[Cose.COSE_KEY_PARAM_QINV.toCoseLabel]?.asBstr?.toByteArray()
            return try {
                RsaPrivateKey(RsaPublicKey(n, e), d, p, q, dp, dq, qInv)
            } finally {
                d.secureZero()
                p?.secureZero()
                q?.secureZero()
                dp?.secureZero()
                dq?.secureZero()
                qInv?.secureZero()
            }
        }

        /**
         * Parses an RSA private key from a JSON Web Key (JWK) object.
         *
         * @param jwk the JSON object representing the RSA private JWK.
         * @return the parsed [RsaPrivateKey].
         */
        fun fromJwk(jwk: JsonObject): RsaPrivateKey {
            require(jwk["kty"]?.jsonPrimitive?.content == "RSA") { "Expected kty=RSA" }
            val n = jwk["n"]!!.jsonPrimitive.content.fromBase64Url()
            val e = jwk["e"]!!.jsonPrimitive.content.fromBase64Url()
            val d = jwk["d"]!!.jsonPrimitive.content.fromBase64UrlBytes()
            val p = jwk["p"]?.jsonPrimitive?.content?.fromBase64UrlBytes()
            val q = jwk["q"]?.jsonPrimitive?.content?.fromBase64UrlBytes()
            val dp = jwk["dp"]?.jsonPrimitive?.content?.fromBase64UrlBytes()
            val dq = jwk["dq"]?.jsonPrimitive?.content?.fromBase64UrlBytes()
            val qInv = jwk["qi"]?.jsonPrimitive?.content?.fromBase64UrlBytes()
            return try {
                RsaPrivateKey(RsaPublicKey(n, e), d, p, q, dp, dq, qInv)
            } finally {
                d.secureZero()
                p?.secureZero()
                q?.secureZero()
                dp?.secureZero()
                dq?.secureZero()
                qInv?.secureZero()
            }
        }

        /**
         * Parses an RSA private key from a CBOR [DataItem] encoding a COSE_Key.
         *
         * @param dataItem the CBOR data item.
         * @return the parsed [RsaPrivateKey].
         */
        fun fromDataItem(dataItem: DataItem): RsaPrivateKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
