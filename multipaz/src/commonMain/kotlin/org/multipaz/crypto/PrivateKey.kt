package org.multipaz.crypto

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.OID
import org.multipaz.asn1.SensitiveDer
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * An asymmetric private key.
 */
@CborSerializationImplemented(schemaId = "")
sealed class PrivateKey : AutoCloseable {

    /**
     * `true` if this key has been closed/destroyed, `false` otherwise.
     */
    abstract val isDestroyed: Boolean

    /**
     * Securely zeroes out the private key material in memory and marks this key as destroyed.
     * Subsequent cryptographic operations or property accesses on this instance will throw [IllegalStateException].
     */
    abstract override fun close()

    /**
     * Cryptographic alias for [close].
     */
    fun destroy(): Unit = close()

    /**
     * Throws [IllegalStateException] if this key has already been destroyed.
     */
    protected fun checkNotDestroyed() {
        check(!isDestroyed) { "PrivateKey has already been destroyed." }
    }

    /**
     * Creates a [CoseKey] object for the key.
     *
     * @param additionalLabels additional labels to include.
     * @return the [CoseKey] representation of this private key.
     */
    abstract fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem> = emptyMap()): CoseKey

    /**
     * Encode this key in PEM format.
     *
     * @return a PEM encoded string.
     */
    abstract fun toPem(): String

    /**
     * Serializes this private key as a CBOR [DataItem] encoding a COSE_Key.
     *
     * @return the [DataItem] representation.
     */
    fun toDataItem(): DataItem = toCoseKey().toDataItem()

    /**
     * Encodes the private key as a JSON Web Key according to
     * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
     *
     * @param additionalClaims additional claims to include or `null`.
     * @return a JSON Web Key.
     */
    abstract fun toJwk(
        additionalClaims: JsonObject? = null
    ): JsonObject

    /**
     * Creates an independent duplicate of this private key with its own lifecycle and memory buffer.
     * The returned key must be closed independently.
     *
     * @return a new [PrivateKey] instance containing the same key material.
     * @throws IllegalStateException if this key has already been destroyed.
     */
    abstract fun duplicate(): PrivateKey

    /**
     * The public part of the key.
     */
    abstract val publicKey: PublicKey

    companion object {
        /**
         * Creates a [PrivateKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM encoded string.
         * @param publicKey the corresponding public key or null.
         * @return a new [PrivateKey]
         * @throws IllegalArgumentException if the PEM is malformed, uses an unsupported version or
         *   algorithm OID, or [publicKey] is missing or incompatible with the key type.
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String, publicKey: PublicKey? = null): PrivateKey {
            if (pemEncoding.contains("-----BEGIN RSA PRIVATE KEY-----")) {
                return RsaPrivateKey.fromPem(pemEncoding, publicKey as? RsaPublicKey)
            }
            val encoded = Base64.Mime.decode(
                pemEncoding
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .trim()
            )
            return try {
                val privateKeyInfo = SensitiveDer.decodeSequence(encoded)
                require(privateKeyInfo.size >= 3) { "Invalid PrivateKeyInfo SEQUENCE" }
                val version = SensitiveDer.parseLong(privateKeyInfo[0])
                if (version != 0L && version != 1L) {
                    throw IllegalArgumentException("Unexpected version $version")
                }
                val privateKeyAlgorithm = SensitiveDer.requireSequence(privateKeyInfo[1])
                require(privateKeyAlgorithm.isNotEmpty()) { "Missing algorithm OID in PrivateKeyInfo" }
                val algorithmOid = SensitiveDer.parseOid(privateKeyAlgorithm[0])
                when (algorithmOid) {
                    OID.RSA_ENCRYPTION.oid -> {
                        RsaPrivateKey.fromPrivateKeyInfo(encoded, publicKey as? RsaPublicKey)
                    }
                    OID.ML_DSA_44.oid,
                    OID.ML_DSA_65.oid,
                    OID.ML_DSA_87.oid -> {
                        require(publicKey == null || publicKey is MlDsaPublicKey) {
                            "Public key must be an MlDsaPublicKey for ML-DSA private key"
                        }
                        MlDsaPrivateKey.fromPkcs8(
                            encoded,
                            (publicKey as? MlDsaPublicKey)
                                ?: throw IllegalArgumentException("publicKey must be provided for ML-DSA private key")
                        )
                    }
                    OID.ML_DSA_44_ED25519_SHA512.oid,
                    OID.ML_DSA_44_ECDSA_P256_SHA256.oid,
                    OID.ML_DSA_65_ECDSA_P256_SHA512.oid,
                    OID.ML_DSA_65_ECDSA_P384_SHA512.oid,
                    OID.ML_DSA_87_ECDSA_P384_SHA512.oid -> {
                        require(publicKey == null || publicKey is HybridPublicKey) {
                            "Public key must be a HybridPublicKey for composite private key"
                        }
                        HybridPrivateKey.fromPkcs8(
                            encoded,
                            publicKey as? HybridPublicKey
                        )
                    }
                    OID.ML_KEM_512.oid,
                    OID.ML_KEM_768.oid,
                    OID.ML_KEM_1024.oid -> {
                        require(publicKey == null || publicKey is MlKemPublicKey) {
                            "Public key must be an MlKemPublicKey for ML-KEM private key"
                        }
                        MlKemPrivateKey.fromPkcs8(
                            encoded,
                            (publicKey as? MlKemPublicKey)
                                ?: throw IllegalArgumentException("publicKey must be provided for ML-KEM private key")
                        )
                    }
                    OID.EC_PUBLIC_KEY.oid,
                    "1.3.101.110",
                    "1.3.101.111",
                    "1.3.101.112",
                    "1.3.101.113" -> {
                        require(publicKey == null || publicKey is EcPublicKey) {
                            "Public key must be an EcPublicKey for EC private key"
                        }
                        EcPrivateKey.fromPrivateKeyInfo(
                            encoded,
                            (publicKey as? EcPublicKey)
                                ?: throw IllegalArgumentException("publicKey must be provided for EC private key")
                        )
                    }
                    else -> throw IllegalArgumentException("Unexpected OID $algorithmOid")
                }
            } finally {
                encoded.secureZero()
            }
        }

        /**
         * Gets a [PrivateKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the private key.
         * @throws IllegalArgumentException if [coseKey] has an unknown key type or its key
         *   parameters cannot be parsed.
         */
        fun fromCoseKey(coseKey: CoseKey): PrivateKey =
            when (coseKey.keyType) {
                Cose.COSE_KEY_TYPE_EC2.toDataItem(),
                Cose.COSE_KEY_TYPE_OKP.toDataItem() -> {
                    EcPrivateKey.fromCoseKey(coseKey)
                }
                Cose.COSE_KEY_TYPE_RSA.toDataItem() -> {
                    RsaPrivateKey.fromCoseKey(coseKey)
                }
                Cose.COSE_KEY_TYPE_AKP.toDataItem() -> {
                    val algNum = coseKey.labels[Cose.COSE_KEY_ALG.toCoseLabel]?.asNumber?.toInt()
                    val alg = algNum?.let { Algorithm.fromCoseAlgorithmIdentifier(it) }
                    if (alg != null && alg.isMlDsa) {
                        MlDsaPrivateKey.fromCoseKey(coseKey)
                    } else if (alg != null && alg.isHybridSigning) {
                        HybridPrivateKey.fromCoseKey(coseKey)
                    } else if (alg != null && alg.isMlKem) {
                        MlKemPrivateKey.fromCoseKey(coseKey)
                    } else if (alg != null && alg.isHybridKem) {
                        HybridKemPrivateKey.fromCoseKey(coseKey)
                    } else {
                        val pubSize = coseKey.labels[Cose.COSE_KEY_PARAM_PUB_KEY.toCoseLabel]?.asBstr?.size ?: 0
                        if (pubSize in listOf(1312, 1952, 2592)) {
                            MlDsaPrivateKey.fromCoseKey(coseKey)
                        } else if (pubSize in listOf(800, 1184, 1568)) {
                            MlKemPrivateKey.fromCoseKey(coseKey)
                        } else if (HybridSigning.specForPublicKeySizeOrNull(pubSize) != null) {
                            HybridPrivateKey.fromCoseKey(coseKey)
                        } else if (HybridKem.specForPublicKeySizeOrNull(pubSize) != null) {
                            HybridKemPrivateKey.fromCoseKey(coseKey)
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
         * Creates a [PrivateKey] from a JSON Web Key according to
         * [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
         *
         * @param jwk the JSON Web Key.
         * @return the private key.
         * @throws IllegalArgumentException if [jwk] has an unsupported key type, unsupported AKP
         *   algorithm, or missing/invalid parameters.
         */
        fun fromJwk(jwk: JsonObject): PrivateKey {
            return when (val kty = jwk["kty"]?.jsonPrimitive?.content) {
                "OKP", "EC" -> EcPrivateKey.fromJwk(jwk)
                "RSA" -> RsaPrivateKey.fromJwk(jwk)
                "AKP" -> {
                    val algName = jwk["alg"]?.jsonPrimitive?.content
                        ?: throw IllegalArgumentException("Missing alg in AKP JWK")
                    val alg = Algorithm.fromJoseAlgorithmIdentifier(algName)
                    val hpkeKemAlg = alg.hpkeCipherSuite?.kem?.kemAlgorithm
                    when {
                        alg.isHybridSigning -> HybridPrivateKey.fromJwk(jwk)
                        alg.isMlDsa -> MlDsaPrivateKey.fromJwk(jwk)
                        alg.isMlKem || hpkeKemAlg?.isMlKem == true -> MlKemPrivateKey.fromJwk(jwk)
                        alg.isHybridKem || hpkeKemAlg?.isHybridKem == true -> HybridKemPrivateKey.fromJwk(jwk)
                        else -> throw IllegalArgumentException("Unsupported AKP algorithm $algName")
                    }
                }
                else -> throw IllegalArgumentException("Unsupported key type $kty")
            }
        }

        /**
         * Parses a [PrivateKey] from a CBOR [DataItem] encoding a COSE_Key.
         *
         * @param dataItem the [DataItem] encoding the key.
         * @return the parsed [PrivateKey].
         */
        fun fromDataItem(dataItem: DataItem): PrivateKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
