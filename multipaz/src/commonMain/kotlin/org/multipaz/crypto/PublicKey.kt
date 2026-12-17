package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.OID
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * An asymmetric public key.
 */
@CborSerializationImplemented(schemaId = "")
sealed class PublicKey {

    /**
     * Creates a [CoseKey] object for the key.
     *
     * @param additionalLabels additional labels to include.
     * @return the [CoseKey] representation of this public key.
     */
    abstract fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem> = emptyMap()): CoseKey

    /**
     * Encode this key in PEM format.
     *
     * @return a PEM encoded string.
     */
    abstract fun toPem(): String

    /**
     * Encodes the public key as a JSON Web Key according to
     * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
     *
     * @param additionalClaims additional claims to include or `null`.
     * @return a JSON Web Key.
     */
    abstract suspend fun toJwk(
        additionalClaims: JsonObject? = null,
    ): JsonObject

    /**
     * Gets the Json Web Key Thumbprint.
     *
     * This is defined in [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638)
     *
     * @param digestAlgorithm the digest algorithm to use for creating the thumbprint.
     * @return the digest bytes of the JWK thumbprint.
     */
    abstract suspend fun toJwkThumbprint(digestAlgorithm: Algorithm): ByteString

    /**
     * Gets the JSON Web Key Thumbprint for this key when represented as a JWK carrying [alg] as
     * its `alg` parameter.
     *
     * For `AKP` keys (such as ML-KEM, ML-DSA, and PQ/T hybrid keys per RFC 9964 Section 3.2 and
     * `draft-ietf-jose-hpke-pq-pqt`), [alg] is validated for compatibility with this key and
     * included in the canonical thumbprint input (`{"alg":...,"kty":"AKP","pub":...}`). For
     * `EC`, `OKP`, and `RSA` keys, RFC 7638 omits `alg` from the canonical thumbprint, so [alg]
     * is ignored and this delegates directly to [toJwkThumbprint].
     *
     * @param digestAlgorithm the digest algorithm to use for creating the thumbprint.
     * @param alg the JWK `alg` parameter associated with this key.
     * @return the digest bytes of the canonical JWK thumbprint input.
     * @throws IllegalArgumentException if this is an `AKP` key and [alg] is not compatible with
     *   its key type.
     */
    open suspend fun toJwkThumbprint(
        digestAlgorithm: Algorithm,
        alg: Algorithm,
    ): ByteString = toJwkThumbprint(digestAlgorithm)

    /**
     * Serializes this public key as a CBOR [DataItem] encoding a COSE_Key.
     *
     * @return the [DataItem] representation.
     */
    fun toDataItem(): DataItem = toCoseKey().toDataItem()

    /**
     * The [EcCurve] for this key if it is an elliptic curve key, or `null` if not an EC key.
     */
    open val curve: EcCurve?
        get() = null


    companion object {
        /**
         * Creates a [PublicKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM encoded string.
         * @return a new [PublicKey].
         * @throws IllegalArgumentException if [pemEncoding] uses an unsupported algorithm OID or is
         *   malformed.
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String): PublicKey {
            val encoded = Base64.Mime.decode(
                pemEncoding
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .trim()
            ).wrapAsByteStringUnsafe()
            val subjectPublicKeyInfo = ASN1.decode(encoded) as ASN1Sequence
            val algorithmIdentifier = subjectPublicKeyInfo.elements[0] as ASN1Sequence
            val algorithmOid = (algorithmIdentifier.elements[0] as ASN1ObjectIdentifier).oid
            return when (algorithmOid) {
                OID.RSA_ENCRYPTION.oid -> {
                    RsaPublicKey.fromSubjectPublicKeyInfo(encoded)
                }
                OID.ML_DSA_44.oid,
                OID.ML_DSA_65.oid,
                OID.ML_DSA_87.oid -> {
                    MlDsaPublicKey.fromSubjectPublicKeyInfo(encoded)
                }
                OID.ML_DSA_44_ED25519_SHA512.oid,
                OID.ML_DSA_44_ECDSA_P256_SHA256.oid,
                OID.ML_DSA_65_ECDSA_P256_SHA512.oid,
                OID.ML_DSA_65_ECDSA_P384_SHA512.oid,
                OID.ML_DSA_87_ECDSA_P384_SHA512.oid -> {
                    HybridPublicKey.fromSubjectPublicKeyInfo(encoded)
                }
                OID.ML_KEM_512.oid,
                OID.ML_KEM_768.oid,
                OID.ML_KEM_1024.oid -> {
                    MlKemPublicKey.fromSubjectPublicKeyInfo(encoded)
                }
                OID.EC_PUBLIC_KEY.oid,
                "1.3.101.110",
                "1.3.101.111",
                "1.3.101.112",
                "1.3.101.113" -> {
                    EcPublicKey.fromPem(pemEncoding)
                }
                else -> throw IllegalArgumentException("Unsupported algorithm OID $algorithmOid")
            }
        }

        /**
         * Gets a [PublicKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the public key.
         * @throws IllegalArgumentException if [coseKey] has an unknown key type or its key
         *   parameters cannot be parsed.
         */
        fun fromCoseKey(coseKey: CoseKey): PublicKey =
            when (coseKey.keyType) {
                Cose.COSE_KEY_TYPE_EC2.toDataItem(),
                Cose.COSE_KEY_TYPE_OKP.toDataItem() -> {
                    EcPublicKey.fromCoseKey(coseKey)
                }
                Cose.COSE_KEY_TYPE_RSA.toDataItem() -> {
                    RsaPublicKey.fromCoseKey(coseKey)
                }
                Cose.COSE_KEY_TYPE_AKP.toDataItem() -> {
                    val algNum = coseKey.labels[Cose.COSE_KEY_ALG.toCoseLabel]?.asNumber?.toInt()
                    val alg = algNum?.let { Algorithm.fromCoseAlgorithmIdentifier(it) }
                    if (alg != null && alg.isMlDsa) {
                        MlDsaPublicKey.fromCoseKey(coseKey)
                    } else if (alg != null && alg.isHybridSigning) {
                        HybridPublicKey.fromCoseKey(coseKey)
                    } else if (alg != null && alg.isMlKem) {
                        MlKemPublicKey.fromCoseKey(coseKey)
                    } else if (alg != null && alg.isHybridKem) {
                        HybridKemPublicKey.fromCoseKey(coseKey)
                    } else {
                        val pubSize = coseKey.labels[Cose.COSE_KEY_PARAM_PUB_KEY.toCoseLabel]?.asBstr?.size ?: 0
                        if (pubSize in listOf(1312, 1952, 2592)) {
                            MlDsaPublicKey.fromCoseKey(coseKey)
                        } else if (pubSize in listOf(800, 1184, 1568)) {
                            MlKemPublicKey.fromCoseKey(coseKey)
                        } else if (HybridSigning.specForPublicKeySizeOrNull(pubSize) != null) {
                            HybridPublicKey.fromCoseKey(coseKey)
                        } else if (HybridKem.specForPublicKeySizeOrNull(pubSize) != null) {
                            HybridKemPublicKey.fromCoseKey(coseKey)
                        } else {
                            throw IllegalArgumentException("Cannot determine AKP key type for size $pubSize")
                        }
                    }
                }
                else -> {
                    throw IllegalArgumentException("Unknown key type ${coseKey.keyType}")
                }
            }

        /**
         * Creates a [PublicKey] from a JSON Web Key according to
         * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
         *
         * @param jwk the JSON Web Key.
         * @return the public key.
         * @throws IllegalArgumentException if [jwk] has an unsupported key type, unsupported AKP
         *   algorithm, or missing/invalid parameters.
         */
        fun fromJwk(jwk: JsonObject): PublicKey {
            return when (val kty = jwk["kty"]?.jsonPrimitive?.content) {
                "OKP", "EC" -> EcPublicKey.fromJwk(jwk)
                "RSA" -> RsaPublicKey.fromJwk(jwk)
                "AKP" -> {
                    val algName = jwk["alg"]?.jsonPrimitive?.content
                        ?: throw IllegalArgumentException("Missing alg in AKP JWK")
                    val alg = Algorithm.fromJoseAlgorithmIdentifier(algName)
                    val hpkeKemAlg = alg.hpkeCipherSuite?.kem?.kemAlgorithm
                    when {
                        alg.isHybridSigning -> HybridPublicKey.fromJwk(jwk)
                        alg.isMlDsa -> MlDsaPublicKey.fromJwk(jwk)
                        alg.isMlKem || hpkeKemAlg?.isMlKem == true -> MlKemPublicKey.fromJwk(jwk)
                        alg.isHybridKem || hpkeKemAlg?.isHybridKem == true -> HybridKemPublicKey.fromJwk(jwk)
                        else -> throw IllegalArgumentException("Unsupported AKP algorithm $algName")
                    }
                }
                else -> throw IllegalArgumentException("Unsupported key type $kty")
            }
        }

        /**
         * Parses a [PublicKey] from a CBOR [DataItem] encoding a COSE_Key.
         *
         * @param dataItem the [DataItem] encoding the key.
         * @return the parsed [PublicKey].
         */
        fun fromDataItem(dataItem: DataItem): PublicKey {
            return CoseKey.fromDataItem(dataItem).publicKey
        }
    }
}
