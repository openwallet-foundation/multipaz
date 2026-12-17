package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1BitString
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
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * An ML-KEM (FIPS 203) public key.
 *
 * @param algorithm the ML-KEM algorithm ([Algorithm.ML_KEM_512], [Algorithm.ML_KEM_768], or [Algorithm.ML_KEM_1024]).
 * @param encoded the raw encoded public key bytes as specified in FIPS 203.
 */
@CborSerializationImplemented(schemaId = "")
data class MlKemPublicKey(
    val algorithm: Algorithm,
    val encoded: ByteString
) : PublicKey() {

    init {
        require(algorithm in listOf(Algorithm.ML_KEM_512, Algorithm.ML_KEM_768, Algorithm.ML_KEM_1024)) {
            "Algorithm $algorithm is not an ML-KEM algorithm"
        }
        val expectedSize = when (algorithm) {
            Algorithm.ML_KEM_512 -> 800
            Algorithm.ML_KEM_768 -> 1184
            Algorithm.ML_KEM_1024 -> 1568
            else -> throw IllegalArgumentException()
        }
        require(encoded.size == expectedSize) {
            "Invalid public key size ${encoded.size} for $algorithm, expected $expectedSize"
        }
    }

    override fun toCoseKey(additionalLabels: Map<CoseLabel, DataItem>): CoseKey =
        CoseKey(
            mapOf(
                Pair(Cose.COSE_KEY_KTY.toCoseLabel, Cose.COSE_KEY_TYPE_AKP.toDataItem()),
                Pair(Cose.COSE_KEY_PARAM_PUB_KEY.toCoseLabel, encoded.toDataItem()),
            ) + additionalLabels
        )

    override suspend fun toJwk(additionalClaims: JsonObject?): JsonObject =
        buildJsonObject {
            put("kty", "AKP")
            put("alg", algorithm.joseAlgorithmIdentifier!!)
            put("pub", encoded.toBase64Url())
            if (additionalClaims != null) {
                for ((k, v) in additionalClaims) {
                    put(k, v)
                }
            }
        }

    override suspend fun toJwkThumbprint(digestAlgorithm: Algorithm): ByteString =
        toJwkThumbprint(digestAlgorithm, algorithm)

    override suspend fun toJwkThumbprint(
        digestAlgorithm: Algorithm,
        alg: Algorithm,
    ): ByteString {
        require(alg == algorithm || alg.hpkeCipherSuite?.kem?.kemAlgorithm == algorithm) {
            "JWK algorithm $alg is not compatible with $algorithm"
        }
        val joseAlgId = alg.joseAlgorithmIdentifier
            ?: throw IllegalArgumentException("Algorithm $alg has no JOSE algorithm identifier")
        val jsonStr = buildJsonObject {
            put("alg", joseAlgId)
            put("kty", "AKP")
            put("pub", encoded.toBase64Url())
        }.toString()
        return Crypto.digest(
            algorithm = digestAlgorithm,
            message = jsonStr.encodeToByteString()
        )
    }

    /**
     * Encodes this public key as a DER-encoded SubjectPublicKeyInfo sequence.
     *
     * @return the DER-encoded SubjectPublicKeyInfo bytes.
     * @throws IllegalArgumentException if [algorithm] is not a supported ML-KEM algorithm.
     */
    fun toSubjectPublicKeyInfo(): ByteString {
        val oid = when (algorithm) {
            Algorithm.ML_KEM_512 -> OID.ML_KEM_512.oid
            Algorithm.ML_KEM_768 -> OID.ML_KEM_768.oid
            Algorithm.ML_KEM_1024 -> OID.ML_KEM_1024.oid
            else -> throw IllegalArgumentException()
        }
        return ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(oid))),
                    ASN1BitString(0, encoded)
                )
            )
        )
    }

    @OptIn(ExperimentalEncodingApi::class)
    override fun toPem(): String {
        val sb = StringBuilder()
        sb.append("-----BEGIN PUBLIC KEY-----\n")
        sb.append(toSubjectPublicKeyInfo().withUnsafeByteArray { Base64.Mime.encode(it) })
        sb.append("\n-----END PUBLIC KEY-----\n")
        return sb.toString()
    }

    companion object {
        /**
         * Decodes a [MlKemPublicKey] from SubjectPublicKeyInfo bytes.
         *
         * @param spkiBytes the DER-encoded SubjectPublicKeyInfo bytes.
         * @return the decoded [MlKemPublicKey].
         * @throws IllegalArgumentException if [spkiBytes] has an unsupported OID or invalid
         *   encoding.
         */
        fun fromSubjectPublicKeyInfo(spkiBytes: ByteString): MlKemPublicKey {
            val seq = ASN1.decode(spkiBytes) as ASN1Sequence
            val algId = seq.elements[0] as ASN1Sequence
            val oid = (algId.elements[0] as ASN1ObjectIdentifier).oid
            val algorithm = when (oid) {
                OID.ML_KEM_512.oid -> Algorithm.ML_KEM_512
                OID.ML_KEM_768.oid -> Algorithm.ML_KEM_768
                OID.ML_KEM_1024.oid -> Algorithm.ML_KEM_1024
                else -> throw IllegalArgumentException("Unsupported ML-KEM OID: $oid")
            }
            val subjectPublicKey = (seq.elements[1] as ASN1BitString).value
            return MlKemPublicKey(algorithm, subjectPublicKey)
        }

        /**
         * Decodes a [MlKemPublicKey] from a PEM encoded string.
         *
         * @param pemEncoding the PEM-encoded public key string.
         * @return the decoded [MlKemPublicKey].
         */
        @OptIn(ExperimentalEncodingApi::class)
        fun fromPem(pemEncoding: String): MlKemPublicKey {
            val encoded = Base64.Mime.decode(
                pemEncoding
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .trim()
            )
            return fromSubjectPublicKeyInfo(encoded.wrapAsByteStringUnsafe())
        }

        /**
         * Decodes a [MlKemPublicKey] from a COSE Key.
         *
         * @param coseKey the COSE Key.
         * @return the decoded [MlKemPublicKey].
         * @throws IllegalArgumentException if [coseKey] is not an AKP key, is missing the public
         *   key, or has an unrecognized algorithm or key size.
         */
        fun fromCoseKey(coseKey: CoseKey): MlKemPublicKey {
            require(coseKey.keyType == Cose.COSE_KEY_TYPE_AKP.toDataItem()) {
                "Key type must be AKP (7), got ${coseKey.keyType}"
            }
            val pubBytes = coseKey.labels[Cose.COSE_KEY_PARAM_PUB_KEY.toCoseLabel]?.asBstr
                ?: throw IllegalArgumentException("Missing pub key in COSE Key")
            val algNum = coseKey.labels[Cose.COSE_KEY_ALG.toCoseLabel]?.asNumber?.toInt()
            val algorithm = if (algNum != null) {
                Algorithm.fromCoseAlgorithmIdentifier(algNum)
            } else {
                when (pubBytes.size) {
                    800 -> Algorithm.ML_KEM_512
                    1184 -> Algorithm.ML_KEM_768
                    1568 -> Algorithm.ML_KEM_1024
                    else -> throw IllegalArgumentException("Cannot determine ML-KEM algorithm from key size ${pubBytes.size}")
                }
            }
            return MlKemPublicKey(algorithm, pubBytes)
        }

        /**
         * Decodes a [MlKemPublicKey] from a JSON Web Key.
         *
         * Accepts `AKP` JWKs carrying either a raw ML-KEM `alg` (e.g. `"ML-KEM-768"`) or a pure
         * post-quantum JOSE-HPKE `alg` (`"HPKE-12"`, `"HPKE-12-KE"`, `"HPKE-13"`, `"HPKE-13-KE"`).
         *
         * @param jwk the JSON Web Key.
         * @return the decoded [MlKemPublicKey].
         * @throws IllegalArgumentException if [jwk] is not an AKP key, is missing `alg` or `pub`,
         *   or does not specify an ML-KEM or ML-KEM HPKE algorithm.
         */
        fun fromJwk(jwk: JsonObject): MlKemPublicKey {
            val kty = jwk["kty"]?.jsonPrimitive?.content
            require(kty == "AKP") { "Expected kty to be AKP, got $kty" }
            val algStr = jwk["alg"]?.jsonPrimitive?.content
                ?: throw IllegalArgumentException("Missing alg in JWK")
            val parsedAlg = Algorithm.fromJoseAlgorithmIdentifier(algStr)
            val resolvedAlg = when {
                parsedAlg.isMlKem -> parsedAlg
                parsedAlg.isJoseHpke && parsedAlg.hpkeCipherSuite?.kem?.kemAlgorithm?.isMlKem == true ->
                    parsedAlg.hpkeCipherSuite!!.kem.kemAlgorithm!!
                else -> throw IllegalArgumentException("Not an ML-KEM algorithm: $algStr")
            }
            val pubBase64 = jwk["pub"]?.jsonPrimitive?.content
                ?: throw IllegalArgumentException("Missing pub in JWK")
            return MlKemPublicKey(resolvedAlg, pubBase64.fromBase64Url())
        }

        /**
         * Decodes a [MlKemPublicKey] from a CBOR data item.
         *
         * @param dataItem the CBOR [DataItem] encoding a COSE_Key.
         * @return the decoded [MlKemPublicKey].
         */
        fun fromDataItem(dataItem: DataItem): MlKemPublicKey {
            return fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}
