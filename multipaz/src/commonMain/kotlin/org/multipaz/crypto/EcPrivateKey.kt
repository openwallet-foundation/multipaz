package org.multipaz.crypto

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.OID
import org.multipaz.asn1.SensitiveDer
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.X509SignedBuilder.Companion.getCurveAlgorithmSeq
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromBase64UrlBytes
import org.multipaz.util.withUnsafeByteArray
import kotlin.io.encoding.Base64

/**
 * An EC private key.
 *
 * @param curve the curve of the key.
 * @param d the private value of the key.
 */
@CborSerializationImplemented(schemaId = "SKWtVGTV5zyQis4cbfJ9Llls7qIMkcth6Fb3jnTael8")
sealed class EcPrivateKey(
    open val curve: EcCurve,
    d: ByteArray,
) : PrivateKey() {

    private val _d: ByteArray = d.copyOf()

    private var _isDestroyed: Boolean = false
    final override val isDestroyed: Boolean
        get() = _isDestroyed

    private val disposer = KeyDisposer.register(this) {
        _d.secureZero()
    }

    /**
     * The private scalar (d) of the key.
     *
     * @throws IllegalStateException if this key has been destroyed.
     */
    open val d: ByteArray
        get() {
            checkNotDestroyed()
            return _d
        }

    final override fun close() {
        if (!_isDestroyed) {
            _isDestroyed = true
            _d.secureZero()
            disposer.dispose()
        }
    }

    /**
     * Creates a [CoseKey] object for the key.
     *
     * The resulting object contains [Cose.COSE_KEY_KTY], [Cose.COSE_KEY_PARAM_CRV],
     * [Cose.COSE_KEY_PARAM_D], [Cose.COSE_KEY_PARAM_X] and also [Cose.COSE_KEY_PARAM_Y]
     * in case of a double-coordinate curve.
     *
     * @param additionalLabels additional labels to include.
     */
    abstract override fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem>): CoseKey

    abstract override fun duplicate(): EcPrivateKey

    /**
     * Encode this key in PEM format
     *
     * @return a PEM encoded string.
     */
    override fun toPem(): String {
        checkNotDestroyed()
        // Generates this according to https://datatracker.ietf.org/doc/html/rfc5208
        //
        val innerDer = when (this) {
            is EcPrivateKeyDoubleCoordinate -> {
                val curveOid = when (curve) {
                    EcCurve.P256 -> OID.EC_CURVE_P256
                    EcCurve.P384 -> OID.EC_CURVE_P384
                    EcCurve.P521 -> OID.EC_CURVE_P521
                    EcCurve.BRAINPOOLP256R1 -> OID.EC_CURVE_BRAINPOOLP256R1
                    EcCurve.BRAINPOOLP320R1 -> OID.EC_CURVE_BRAINPOOLP320R1
                    EcCurve.BRAINPOOLP384R1 -> OID.EC_CURVE_BRAINPOOLP384R1
                    EcCurve.BRAINPOOLP512R1 -> OID.EC_CURVE_BRAINPOOLP512R1
                    else -> throw IllegalStateException("Unexpected curve $curve")
                }
                val dOctetDer = SensitiveDer.encodeOctetString(d)
                val curveParamDer = SensitiveDer.encodeConstructed(
                    ASN1TagClass.CONTEXT_SPECIFIC,
                    0,
                    SensitiveDer.encodeOid(curveOid.oid)
                )
                try {
                    SensitiveDer.encodeSequence(
                        SensitiveDer.encodeInteger(1L),
                        dOctetDer,
                        curveParamDer
                    )
                } finally {
                    dOctetDer.secureZero()
                }
            }
            is EcPrivateKeyOkp -> SensitiveDer.encodeOctetString(d)
        }
        val privOctetDer = try {
            SensitiveDer.encodeOctetString(innerDer)
        } finally {
            innerDer.secureZero()
        }
        val pkcs8Der = try {
            SensitiveDer.encodeSequence(
                SensitiveDer.encodeInteger(0L),
                SensitiveDer.encodePublicObject(curve.getCurveAlgorithmSeq()),
                privOctetDer
            )
        } finally {
            privOctetDer.secureZero()
        }
        return try {
            val sb = StringBuilder()
            sb.append("-----BEGIN PRIVATE KEY-----\n")
            sb.append(Base64.Mime.encode(pkcs8Der))
            sb.append("\n-----END PRIVATE KEY-----\n")
            sb.toString()
        } finally {
            pkcs8Der.secureZero()
        }
    }

    /**
     * Encodes the private key as a JSON Web Key according to
     * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
     *
     * By default this only includes the `kty`, `crv`, `d`, `x`, `y` (if double-coordinate) claims,
     * use [additionalClaims] to include other claims.
     *
     * @param additionalClaims additional claims to include or `null`.
     * @return a JSON Web Key.
     */
    abstract override fun toJwk(
        additionalClaims: JsonObject?
    ): JsonObject

    /**
     * The public part of the key.
     */
    abstract override val publicKey: EcPublicKey

    companion object {
        internal fun fromPrivateKeyInfo(derEncoded: ByteArray, publicKey: EcPublicKey): EcPrivateKey {
            // Parses this according to https://datatracker.ietf.org/doc/html/rfc5208
            //
            val privateKeyInfo = SensitiveDer.decodeSequence(derEncoded)
            require(privateKeyInfo.size >= 3) { "Invalid PrivateKeyInfo SEQUENCE" }
            val version = SensitiveDer.parseLong(privateKeyInfo[0])
            if (version != 0L) {
                throw IllegalArgumentException("Unexpected version $version")
            }
            val privateKeyAlgorithm = SensitiveDer.requireSequence(privateKeyInfo[1])
            require(privateKeyAlgorithm.isNotEmpty()) { "Missing algorithm OID in PrivateKeyInfo" }
            val algorithmOid = SensitiveDer.parseOid(privateKeyAlgorithm[0])
            val curve = when (algorithmOid) {
                OID.EC_PUBLIC_KEY.oid -> {
                    require(privateKeyAlgorithm.size >= 2) { "Missing EC curve OID in PrivateKeyInfo" }
                    val ecCurveOid = SensitiveDer.parseOid(privateKeyAlgorithm[1])
                    when (ecCurveOid) {
                        "1.2.840.10045.3.1.7" -> EcCurve.P256
                        "1.3.132.0.34" -> EcCurve.P384
                        "1.3.132.0.35" -> EcCurve.P521
                        "1.3.36.3.3.2.8.1.1.7" -> EcCurve.BRAINPOOLP256R1
                        "1.3.36.3.3.2.8.1.1.9" -> EcCurve.BRAINPOOLP320R1
                        "1.3.36.3.3.2.8.1.1.11" -> EcCurve.BRAINPOOLP384R1
                        "1.3.36.3.3.2.8.1.1.13" -> EcCurve.BRAINPOOLP512R1
                        else -> throw IllegalStateException("Unexpected curve OID $ecCurveOid")
                    }
                }
                "1.3.101.110" -> EcCurve.X25519
                "1.3.101.111" -> EcCurve.X448
                "1.3.101.112" -> EcCurve.ED25519
                "1.3.101.113" -> EcCurve.ED448
                else -> throw IllegalStateException("Unexpected OID $algorithmOid")
            }
            val privateKeyOctet = SensitiveDer.requireOctetString(privateKeyInfo[2])
            return when (curve) {
                EcCurve.P256,
                EcCurve.P384,
                EcCurve.P521,
                EcCurve.BRAINPOOLP256R1,
                EcCurve.BRAINPOOLP320R1,
                EcCurve.BRAINPOOLP384R1,
                EcCurve.BRAINPOOLP512R1 -> {
                    val ecPriv = SensitiveDer.decodeSequence(
                        derEncoded,
                        privateKeyOctet.contentOffset,
                        privateKeyOctet.contentEnd
                    )
                    require(ecPriv.size >= 2) { "Invalid ECPrivateKey SEQUENCE" }
                    val emVersion = SensitiveDer.parseLong(ecPriv[0])
                    if (emVersion != 1L) {
                        throw IllegalArgumentException("Unexpected version $emVersion")
                    }
                    val keyOctet = SensitiveDer.requireOctetString(ecPriv[1])
                    publicKey as EcPublicKeyDoubleCoordinate
                    val dArr = keyOctet.copyContentBytes()
                    try {
                        EcPrivateKeyDoubleCoordinate(
                            curve = curve,
                            d = dArr,
                            x = publicKey.x,
                            y = publicKey.y
                        )
                    } finally {
                        dArr.secureZero()
                    }
                }
                EcCurve.ED25519,
                EcCurve.X25519,
                EcCurve.ED448,
                EcCurve.X448 -> {
                    val keyOctet = SensitiveDer.requireOctetString(
                        SensitiveDer.decodeWhole(
                            derEncoded,
                            privateKeyOctet.contentOffset,
                            privateKeyOctet.contentEnd
                        )
                    )
                    publicKey as EcPublicKeyOkp
                    val dArr = keyOctet.copyContentBytes()
                    try {
                        EcPrivateKeyOkp(
                            curve = curve,
                            d = dArr,
                            x = publicKey.x,
                        )
                    } finally {
                        dArr.secureZero()
                    }
                }
            }
        }

        /**
         * Creates an [EcPrivateKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM encoded string.
         * @param publicKey the corresponding public key.
         * @return a new [EcPrivateKey]
         */
        fun fromPem(pemEncoding: String, publicKey: EcPublicKey): EcPrivateKey {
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
         * Gets a [EcPrivateKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the private key.
         * @throws IllegalArgumentException if [coseKey] has an unknown key type or unsupported curve.
         */
        fun fromCoseKey(coseKey: CoseKey): EcPrivateKey =
            when (coseKey.keyType) {
                Cose.COSE_KEY_TYPE_EC2.toDataItem() -> {
                    val curve = EcCurve.fromInt(
                        coseKey.labels[Cose.COSE_KEY_PARAM_CRV.toCoseLabel]!!.asNumber.toInt()
                    )
                    val keySizeOctets = (curve.bitSize + 7) / 8
                    val x = coseKey.labels[Cose.COSE_KEY_PARAM_X.toCoseLabel]!!.asBstr
                    val y = coseKey.labels[Cose.COSE_KEY_PARAM_Y.toCoseLabel]!!.asBstr
                    val d = coseKey.labels[Cose.COSE_KEY_PARAM_D.toCoseLabel]!!.asBstr
                    check(x.size == keySizeOctets)
                    check(y.size == keySizeOctets)
                    d.withUnsafeByteArray { dArr ->
                        EcPrivateKeyDoubleCoordinate(curve, dArr, x, y)
                    }
                }

                Cose.COSE_KEY_TYPE_OKP.toDataItem() -> {
                    val curve = EcCurve.fromInt(
                        coseKey.labels[Cose.COSE_KEY_PARAM_CRV.toCoseLabel]!!.asNumber.toInt()
                    )
                    val x = coseKey.labels[Cose.COSE_KEY_PARAM_X.toCoseLabel]!!.asBstr
                    val d = coseKey.labels[Cose.COSE_KEY_PARAM_D.toCoseLabel]!!.asBstr
                    d.withUnsafeByteArray { dArr ->
                        EcPrivateKeyOkp(curve, dArr, x)
                    }
                }

                else -> {
                    throw IllegalArgumentException("Unknown key type ${coseKey.keyType}")
                }
            }

        /**
         * Creates a [EcPrivateKey] from a JSON Web Key according to
         * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
         *
         * @param jwk the JSON Web Key.
         * @return the private key.
         * @throws IllegalArgumentException if [jwk] uses an unsupported key type or curve.
         */
        fun fromJwk(jwk: JsonObject): EcPrivateKey {
            return when (val kty = jwk["kty"]!!.jsonPrimitive.content) {
                "OKP" -> {
                    val d = jwk["d"]!!.jsonPrimitive.content.fromBase64UrlBytes()
                    try {
                        EcPrivateKeyOkp(
                            EcCurve.fromJwkName(jwk["crv"]!!.jsonPrimitive.content),
                            d,
                            jwk["x"]!!.jsonPrimitive.content.fromBase64Url()
                        )
                    } finally {
                        d.secureZero()
                    }
                }
                "EC" -> {
                    val d = jwk["d"]!!.jsonPrimitive.content.fromBase64UrlBytes()
                    try {
                        EcPrivateKeyDoubleCoordinate(
                            EcCurve.fromJwkName(jwk["crv"]!!.jsonPrimitive.content),
                            d,
                            jwk["x"]!!.jsonPrimitive.content.fromBase64Url(),
                            jwk["y"]!!.jsonPrimitive.content.fromBase64Url()
                        )
                    } finally {
                        d.secureZero()
                    }
                }
                else -> throw IllegalArgumentException("Unsupported key type $kty")
            }
        }

        /**
         * Gets an [EcPrivateKey] from a CBOR [DataItem] encoding a COSE_Key.
         *
         * @param dataItem the [DataItem] encoding the key, must have been encoded with [toDataItem].
         * @return the parsed [EcPrivateKey].
         * @throws IllegalArgumentException if [dataItem] is not a valid COSE_Key for an EC private
         *   key or uses an unsupported curve or key type.
         * @throws IllegalStateException if [dataItem] has invalid COSE_Key label keys or fails
         *   key-parameter validation.
         */
        fun fromDataItem(dataItem: DataItem): EcPrivateKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
