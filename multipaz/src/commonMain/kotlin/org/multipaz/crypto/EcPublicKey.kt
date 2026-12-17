package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1BitString
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.X509SignedBuilder.Companion.getCurveAlgorithmSeq
import org.multipaz.util.fromBase64Url
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * An EC Public Key.
 *
 * @param curve the curve of the key.
 */
@CborSerializationImplemented(schemaId = "elQPzwBQGz5CU2YDTAgAa5l5sTHdJrxubfMWHJcHjHU")
sealed class EcPublicKey(
    open override val curve: EcCurve
) : PublicKey() {

    /**
     * Creates a [CoseKey] object for the key.
     *
     * The resulting object contains [Cose.COSE_KEY_KTY], [Cose.COSE_KEY_PARAM_CRV],
     * [Cose.COSE_KEY_PARAM_X] and also [Cose.COSE_KEY_PARAM_Y] in case of a double-
     * coordinate curve.
     *
     * @param additionalLabels additional labels to include.
     */
    abstract override fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem>): CoseKey

    /**
     * Encode this key in PEM format
     *
     * @return a PEM encoded string.
     */
    override fun toPem(): String {
        val subjectPublicKey = when (this) {
            is EcPublicKeyDoubleCoordinate -> {
                asUncompressedPointEncoding
            }
            is EcPublicKeyOkp -> {
                x
            }
        }
        val subjectPublicKeyInfoSeq = ASN1Sequence(listOf(
            curve.getCurveAlgorithmSeq(),
            ASN1BitString(0, subjectPublicKey)
        ))
        val sb = StringBuilder()
        sb.append("-----BEGIN PUBLIC KEY-----\n")
        sb.append(ASN1.encode(subjectPublicKeyInfoSeq).withUnsafeByteArray { Base64.Mime.encode(it) })
        sb.append("\n-----END PUBLIC KEY-----\n")
        return sb.toString()
    }

    /**
     * Encodes the public key as a JSON Web Key according to
     * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
     *
     * By default this only includes the `kty`, `crv`, `x`, `y` (if double-coordinate) claims,
     * use [additionalClaims] to include other claims.
     *
     * @param additionalClaims additional claims to include or `null`.
     * @return a JSON Web Key.
     */
    abstract override suspend fun toJwk(
        additionalClaims: JsonObject?,
    ): JsonObject

    /**
     * Gets the Json Web Key Thumbprint.
     *
     * This is defined in [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638)
     *
     * @param digestAlgorithm the digest algorithm to use for creating the thumbprint.
     */
    abstract override suspend fun toJwkThumbprint(digestAlgorithm: Algorithm): ByteString

    companion object {
        /**
         * Creates an [EcPublicKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM encoded string.
         * @return a new [EcPublicKey].
         * @throws IllegalStateException if the PEM contains an unexpected algorithm or curve OID.
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String): EcPublicKey {
            val encoded = Base64.Mime.decode(pemEncoding
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .trim())
            val subjectPublicKeyInfo = ASN1.decode(encoded.wrapAsByteStringUnsafe()) as ASN1Sequence
            val algorithmIdentifier = subjectPublicKeyInfo.elements[0] as ASN1Sequence
            val algorithmOid = (algorithmIdentifier.elements[0] as ASN1ObjectIdentifier).oid
            val curve = when (algorithmOid) {
                // https://datatracker.ietf.org/doc/html/rfc5480#section-2.1.1
                OID.EC_PUBLIC_KEY.oid -> {
                    val ecCurveString = (algorithmIdentifier.elements[1] as ASN1ObjectIdentifier).oid
                    when (ecCurveString) {
                        "1.2.840.10045.3.1.7" -> EcCurve.P256
                        "1.3.132.0.34" -> EcCurve.P384
                        "1.3.132.0.35" -> EcCurve.P521
                        "1.3.36.3.3.2.8.1.1.7" -> EcCurve.BRAINPOOLP256R1
                        "1.3.36.3.3.2.8.1.1.9" -> EcCurve.BRAINPOOLP320R1
                        "1.3.36.3.3.2.8.1.1.11" -> EcCurve.BRAINPOOLP384R1
                        "1.3.36.3.3.2.8.1.1.13" -> EcCurve.BRAINPOOLP512R1
                        else -> throw IllegalStateException("Unexpected curve OID $ecCurveString")
                    }
                }
                "1.3.101.110" -> EcCurve.X25519
                "1.3.101.111" -> EcCurve.X448
                "1.3.101.112" -> EcCurve.ED25519
                "1.3.101.113" -> EcCurve.ED448
                else -> throw IllegalStateException("Unexpected OID $algorithmOid")
            }
            val keyMaterial = (subjectPublicKeyInfo.elements[1] as ASN1BitString).value
            return when (curve) {
                EcCurve.P256,
                EcCurve.P384,
                EcCurve.P521,
                EcCurve.BRAINPOOLP256R1,
                EcCurve.BRAINPOOLP320R1,
                EcCurve.BRAINPOOLP384R1,
                EcCurve.BRAINPOOLP512R1 -> {
                    EcPublicKeyDoubleCoordinate.fromUncompressedPointEncoding(curve, keyMaterial)
                }
                EcCurve.ED25519,
                EcCurve.X25519,
                EcCurve.ED448,
                EcCurve.X448 -> {
                    val expectedSize = ecOkpPublicKeySize(curve)
                    require(keyMaterial.size == expectedSize) {
                        "Expected $expectedSize-byte public key for $curve, got ${keyMaterial.size}"
                    }
                    EcPublicKeyOkp(curve, keyMaterial)
                }
            }
        }

        /**
         * Gets a [EcPublicKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the public key.
         * @throws IllegalArgumentException if the COSE Key is malformed, uses an unsupported key
         *   type or curve, or contains invalid/off-curve key parameters.
         */
        fun fromCoseKey(coseKey: CoseKey): EcPublicKey {
            val keyType = coseKey.labels[Cose.COSE_KEY_KTY.toCoseLabel]
                ?: throw IllegalArgumentException("Missing key type (1) in COSE_Key")
            return when (keyType) {
                Cose.COSE_KEY_TYPE_EC2.toDataItem() -> {
                    val crvItem = coseKey.labels[Cose.COSE_KEY_PARAM_CRV.toCoseLabel]
                        ?: throw IllegalArgumentException("Missing curve (-1) in EC2 COSE_Key")
                    val crvNumber = crvItem.asNumber
                    require(crvNumber in Int.MIN_VALUE..Int.MAX_VALUE) {
                        "Out-of-range curve ($crvNumber) in EC2 COSE_Key"
                    }
                    val curve = EcCurve.fromInt(crvNumber.toInt())
                    requireDoubleCoordinateCurve(curve)
                    val keySizeOctets = (curve.bitSize + 7) / 8
                    val x = (coseKey.labels[Cose.COSE_KEY_PARAM_X.toCoseLabel]
                        ?: throw IllegalArgumentException("Missing x coordinate (-2) in EC2 COSE_Key")).asBstr
                    require(x.size == keySizeOctets) {
                        "Expected $keySizeOctets-byte x coordinate for $curve, got ${x.size}"
                    }
                    val yItem = coseKey.labels[Cose.COSE_KEY_PARAM_Y.toCoseLabel]
                        ?: throw IllegalArgumentException("Missing y coordinate (-3) in EC2 COSE_Key")
                    val y = when (yItem) {
                        is Bstr -> {
                            require(yItem.value.size == keySizeOctets) {
                                "Expected $keySizeOctets-byte y coordinate for $curve, got ${yItem.value.size}"
                            }
                            EcPointDecompression.checkPointOnCurve(curve, x, yItem.value)
                            yItem.value
                        }
                        Simple.TRUE -> EcPointDecompression.decompressY(curve, x, yParity = true)
                        Simple.FALSE -> EcPointDecompression.decompressY(curve, x, yParity = false)
                        else -> throw IllegalArgumentException(
                            "Expected bstr or bool for EC2 COSE_Key y (-3), got $yItem"
                        )
                    }
                    EcPublicKeyDoubleCoordinate(curve, x, y)
                }

                Cose.COSE_KEY_TYPE_OKP.toDataItem() -> {
                    val crvItem = coseKey.labels[Cose.COSE_KEY_PARAM_CRV.toCoseLabel]
                        ?: throw IllegalArgumentException("Missing curve (-1) in OKP COSE_Key")
                    val crvNumber = crvItem.asNumber
                    require(crvNumber in Int.MIN_VALUE..Int.MAX_VALUE) {
                        "Out-of-range curve ($crvNumber) in OKP COSE_Key"
                    }
                    val curve = EcCurve.fromInt(crvNumber.toInt())
                    val x = (coseKey.labels[Cose.COSE_KEY_PARAM_X.toCoseLabel]
                        ?: throw IllegalArgumentException("Missing x coordinate (-2) in OKP COSE_Key")).asBstr
                    val expectedSize = ecOkpPublicKeySize(curve)
                    require(x.size == expectedSize) {
                        "Expected $expectedSize-byte x coordinate for $curve, got ${x.size}"
                    }
                    EcPublicKeyOkp(curve, x)
                }

                else -> {
                    throw IllegalArgumentException("Unknown key type $keyType")
                }
            }
        }

        /**
         * Creates a [EcPublicKey] from a JSON Web Key according to
         * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
         *
         * @param jwk the JSON Web Key.
         * @return the public key.
         * @throws IllegalArgumentException if the JWK is malformed, uses an unsupported key type or
         *   curve, or contains invalid/off-curve key parameters.
         */
        fun fromJwk(jwk: JsonObject): EcPublicKey {
            val ktyElement = jwk["kty"] as? JsonPrimitive
            require(ktyElement != null && ktyElement.isString) {
                "JWK 'kty' must be a string"
            }
            val crvElement = jwk["crv"] as? JsonPrimitive
            require(crvElement != null && crvElement.isString) {
                "JWK 'crv' must be a string"
            }
            val xElement = jwk["x"] as? JsonPrimitive
            require(xElement != null && xElement.isString) {
                "JWK 'x' must be a string"
            }
            val curve = EcCurve.fromJwkName(crvElement.content)
            val x = xElement.content.fromBase64Url()
            return when (val kty = ktyElement.content) {
                "OKP" -> {
                    val expectedSize = ecOkpPublicKeySize(curve)
                    require(x.size == expectedSize) {
                        "Expected $expectedSize-byte x coordinate for $curve, got ${x.size}"
                    }
                    EcPublicKeyOkp(curve, x)
                }
                "EC" -> {
                    requireDoubleCoordinateCurve(curve)
                    val yElement = jwk["y"] as? JsonPrimitive
                    require(yElement != null && yElement.isString) {
                        "JWK 'y' must be a string"
                    }
                    val y = yElement.content.fromBase64Url()
                    EcPointDecompression.checkPointOnCurve(curve, x, y)
                    EcPublicKeyDoubleCoordinate(curve, x, y)
                }
                else -> throw IllegalArgumentException("Unsupported key type $kty")
            }
        }

        /**
         * Gets an [EcPublicKey] from a CBOR [DataItem] encoding a COSE_Key.
         *
         * @param dataItem the [DataItem] encoding the key, must have been encoded with [toDataItem].
         * @return the parsed [EcPublicKey].
         * @throws IllegalArgumentException if [dataItem] is malformed, uses an unsupported key type
         *   or curve, or contains invalid or off-curve key parameters.
         * @throws IllegalStateException if [dataItem] contains a non-integer, non-text label key.
         */
        fun fromDataItem(dataItem: DataItem): EcPublicKey {
            return CoseKey.fromDataItem(dataItem).ecPublicKey
        }
    }
}
