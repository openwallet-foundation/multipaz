package org.multipaz.tools.frontend

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isNotEmpty
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1BitString
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cose.CoseKey
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.EcPublicKeyOkp
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPrivateKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPrivateKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPrivateKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.util.toHex

/**
 * Metadata describing a selectable cryptographic algorithm option in UI pickers.
 *
 * @property algorithm The underlying Multipaz [Algorithm].
 * @property displayName Short human-readable label for dropdowns.
 * @property description Additional algorithm/security context shown in helper text.
 */
internal data class AlgorithmOption(
    val algorithm: Algorithm,
    val displayName: String,
    val description: String
)

/**
 * Formatted representations of a [PublicKey] or [PrivateKey], tolerant of algorithms
 * (such as CFRG Hybrid KEMs) that intentionally do not define all serialization formats.
 */
internal data class FormattedKeyRepresentations(
    val pem: String?,
    val pemUnavailableReason: String?,
    val jwk: JsonObject?,
    val jwkPretty: String?,
    val jwkUnavailableReason: String?,
    val coseKey: CoseKey?,
    val coseHex: String?,
    val cdn: String?,
    val coseUnavailableReason: String?
)

private val prettyJson = Json { prettyPrint = true }

private val PEM_BLOCK_REGEX = Regex(
    "-----BEGIN ([A-Z0-9 ]+)-----[\\s\\S]*?-----END \\1-----"
)

private val HYBRID_SIGNING_OIDS = setOf(
    OID.ML_DSA_44_ED25519_SHA512.oid,
    OID.ML_DSA_44_ECDSA_P256_SHA256.oid,
    OID.ML_DSA_65_ECDSA_P256_SHA512.oid,
    OID.ML_DSA_65_ECDSA_P384_SHA512.oid,
    OID.ML_DSA_87_ECDSA_P384_SHA512.oid
)

internal val HYBRID_SIGNING_ALGORITHM_OPTIONS: List<AlgorithmOption> = listOf(
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_65_ES256,
        displayName = "ML-DSA-65 + ES256 (NIST Cat 3)",
        description = "IETF PQ/T hybrid signature combining ML-DSA-65 with ECDSA P-256 (SHA-512)."
    ),
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_65_ES384,
        displayName = "ML-DSA-65 + ES384 (NIST Cat 3)",
        description = "IETF PQ/T hybrid signature combining ML-DSA-65 with ECDSA P-384 (SHA-512)."
    ),
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_44_ES256,
        displayName = "ML-DSA-44 + ES256 (NIST Cat 2)",
        description = "IETF PQ/T hybrid signature combining ML-DSA-44 with ECDSA P-256 (SHA-256)."
    ),
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_44_ED25519,
        displayName = "ML-DSA-44 + Ed25519 (NIST Cat 2)",
        description = "IETF PQ/T hybrid signature combining ML-DSA-44 with Ed25519 (SHA-512)."
    ),
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_87_ES384,
        displayName = "ML-DSA-87 + ES384 (NIST Cat 5)",
        description = "IETF PQ/T hybrid signature combining ML-DSA-87 with ECDSA P-384 (SHA-512)."
    )
)

internal val HYBRID_KEM_ALGORITHM_OPTIONS: List<AlgorithmOption> = listOf(
    AlgorithmOption(
        algorithm = Algorithm.MLKEM768_P256,
        displayName = "ML-KEM-768 + ECDH P-256 (NIST Cat 3)",
        description = "PQ/T hybrid KEM combining ML-KEM-768 with ECDH P-256."
    ),
    AlgorithmOption(
        algorithm = Algorithm.MLKEM1024_P384,
        displayName = "ML-KEM-1024 + ECDH P-384 (NIST Cat 5)",
        description = "PQ/T hybrid KEM combining ML-KEM-1024 with ECDH P-384."
    ),
    AlgorithmOption(
        algorithm = Algorithm.MLKEM768_X25519,
        displayName = "ML-KEM-768 + X25519 / X-Wing (NIST Cat 3)",
        description = "PQ/T hybrid KEM combining ML-KEM-768 with X25519 (X-Wing)."
    )
)

private val EC_SIGNING_ALGORITHM_OPTIONS: List<Pair<EcCurve, AlgorithmOption>> = listOf(
    EcCurve.P256 to AlgorithmOption(
        algorithm = Algorithm.ESP256,
        displayName = "ES256 / ESP256 (P-256)",
        description = "ECDSA P-256 with SHA-256 (NIST Cat 1 / 128-bit classical)."
    ),
    EcCurve.P384 to AlgorithmOption(
        algorithm = Algorithm.ESP384,
        displayName = "ES384 / ESP384 (P-384)",
        description = "ECDSA P-384 with SHA-384 (192-bit classical)."
    ),
    EcCurve.P521 to AlgorithmOption(
        algorithm = Algorithm.ESP512,
        displayName = "ES512 / ESP512 (P-521)",
        description = "ECDSA P-521 with SHA-512 (256-bit classical)."
    ),
    EcCurve.ED25519 to AlgorithmOption(
        algorithm = Algorithm.ED25519,
        displayName = "EdDSA (Ed25519)",
        description = "Edwards-curve Digital Signature Algorithm on Curve25519."
    )
)

private val ML_DSA_SIGNING_ALGORITHM_OPTIONS: List<AlgorithmOption> = listOf(
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_65,
        displayName = "ML-DSA-65 (FIPS 204, NIST Cat 3)",
        description = "Pure post-quantum Module-Lattice signature at NIST Category 3."
    ),
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_44,
        displayName = "ML-DSA-44 (FIPS 204, NIST Cat 2)",
        description = "Pure post-quantum Module-Lattice signature at NIST Category 2."
    ),
    AlgorithmOption(
        algorithm = Algorithm.ML_DSA_87,
        displayName = "ML-DSA-87 (FIPS 204, NIST Cat 5)",
        description = "Pure post-quantum Module-Lattice signature at NIST Category 5."
    )
)

/** Returns hybrid PQ/T signing algorithms supported on the current runtime. */
internal fun availableHybridSigningOptions(
    supportedHybridSigning: Set<Algorithm> = Crypto.supportedHybridSigningAlgorithms
): List<AlgorithmOption> =
    HYBRID_SIGNING_ALGORITHM_OPTIONS.filter { it.algorithm in supportedHybridSigning }

/** Returns hybrid PQ/T KEM algorithms supported on the current runtime. */
internal fun availableHybridKemOptions(
    supportedHybridKem: Set<Algorithm> = Crypto.supportedHybridKemAlgorithms
): List<AlgorithmOption> =
    HYBRID_KEM_ALGORITHM_OPTIONS.filter { it.algorithm in supportedHybridKem }

/** Returns all EC, pure ML-DSA, and hybrid PQ/T signing algorithms supported at runtime. */
internal fun availableSigningAlgorithmOptions(
    supportedCurves: Set<EcCurve> = Crypto.supportedCurves,
    supportedMlDsa: Set<Algorithm> = Crypto.supportedMlDsaAlgorithms,
    supportedHybridSigning: Set<Algorithm> = Crypto.supportedHybridSigningAlgorithms
): List<AlgorithmOption> = buildList {
    EC_SIGNING_ALGORITHM_OPTIONS.forEach { (curve, option) ->
        if (curve in supportedCurves) {
            add(option)
        }
    }
    ML_DSA_SIGNING_ALGORITHM_OPTIONS.forEach { option ->
        if (option.algorithm in supportedMlDsa) {
            add(option)
        }
    }
    addAll(availableHybridSigningOptions(supportedHybridSigning))
}

/**
 * Generates an ephemeral [PrivateKey] for any supported EC, ML-DSA, or PQ/T hybrid signing
 * algorithm. Fails closed for encryption/KEM/symmetric/unsupported algorithms.
 */
internal suspend fun createSigningPrivateKey(algorithm: Algorithm): PrivateKey {
    return when {
        algorithm == Algorithm.ES256 || algorithm == Algorithm.ESP256 ->
            Crypto.createEcPrivateKey(EcCurve.P256)
        algorithm == Algorithm.ES384 || algorithm == Algorithm.ESP384 ->
            Crypto.createEcPrivateKey(EcCurve.P384)
        algorithm == Algorithm.ES512 || algorithm == Algorithm.ESP512 ->
            Crypto.createEcPrivateKey(EcCurve.P521)
        algorithm == Algorithm.EDDSA || algorithm == Algorithm.ED25519 ->
            Crypto.createEcPrivateKey(EcCurve.ED25519)
        algorithm == Algorithm.ED448 ->
            Crypto.createEcPrivateKey(EcCurve.ED448)
        algorithm.isMlDsa ->
            Crypto.createMlDsaPrivateKey(algorithm)
        algorithm.isHybridSigning ->
            Crypto.createHybridPrivateKey(algorithm)
        else ->
            throw IllegalArgumentException("Unsupported signing algorithm: ${algorithm.name}")
    }
}

/**
 * Verifies cryptographic correspondence between [privateKey] and [expectedPublicKey] (or
 * self-consistency when [expectedPublicKey] is null), closing [privateKey] if verification fails.
 */
private suspend fun verifyParsedPrivateKey(
    privateKey: PrivateKey,
    expectedPublicKey: PublicKey?,
    requireSigning: Boolean
): PrivateKey {
    val targetPublicKey = expectedPublicKey ?: privateKey.publicKey
    val canVerifySelf = when (privateKey) {
        is EcPrivateKey -> privateKey.curve in Crypto.supportedCurves
        is MlDsaPrivateKey -> privateKey.algorithm in Crypto.supportedMlDsaAlgorithms
        is HybridPrivateKey -> privateKey.algorithm in Crypto.supportedHybridSigningAlgorithms
        is MlKemPrivateKey -> privateKey.algorithm in Crypto.supportedMlKemAlgorithms
        is HybridKemPrivateKey -> privateKey.algorithm in Crypto.supportedHybridKemAlgorithms
        else -> true
    }
    if (expectedPublicKey != null || requireSigning || canVerifySelf) {
        try {
            verifyPrivateKeyMatchesPublicKey(
                privateKey = privateKey,
                expectedPublicKey = targetPublicKey,
                requireSigning = requireSigning
            )
        } catch (e: CancellationException) {
            privateKey.close()
            throw e
        } catch (e: Exception) {
            privateKey.close()
            throw e
        }
    }
    return privateKey
}

/**
 * Parses a PEM-encoded [PrivateKey], resolving an optional accompanying `PUBLIC KEY` block
 * or embedded RFC 5958 `[1]` public key when [expectedPublicKey] is omitted.
 *
 * When [expectedPublicKey] is non-null, any `PUBLIC KEY` block embedded in [pemText] is ignored
 * and the parsed private key is cryptographically verified against [expectedPublicKey].
 */
@OptIn(ExperimentalEncodingApi::class)
internal suspend fun parsePrivateKeyFromPemWithPublicKey(
    pemText: String,
    expectedPublicKey: PublicKey? = null,
    requireSigning: Boolean = false
): PrivateKey {
    val trimmed = pemText.trim()
    require(trimmed.isNotEmpty()) { "Private key PEM input cannot be blank." }

    val blocks = PEM_BLOCK_REGEX.findAll(trimmed).toList()
    val privateBlock = blocks.firstOrNull { match ->
        val header = match.groupValues[1]
        header == "PRIVATE KEY" || header == "EC PRIVATE KEY" || header == "RSA PRIVATE KEY"
    }?.value ?: trimmed

    val resolvedPublicKey = expectedPublicKey ?: blocks.firstOrNull { match ->
        match.groupValues[1] == "PUBLIC KEY"
    }?.value?.let { publicPem ->
        PublicKey.fromPem(publicPem)
    }

    if (resolvedPublicKey != null) {
        val privateKey = PrivateKey.fromPem(privateBlock, resolvedPublicKey)
        return verifyParsedPrivateKey(privateKey, expectedPublicKey, requireSigning)
    }

    if (privateBlock.contains("-----BEGIN RSA PRIVATE KEY-----")) {
        return verifyParsedPrivateKey(RsaPrivateKey.fromPem(privateBlock), null, requireSigning)
    }

    val b64 = privateBlock
        .lines()
        .filterNot { it.startsWith("-----") || it.startsWith("#") }
        .joinToString("")
        .replace(Regex("[\\s\\r\\n\\t]"), "")
    val bytes = Base64.Mime.decode(b64)
    val rootObj = ASN1.decode(ByteString(bytes)) as ASN1Sequence

    val privateKeyAlgorithm = (
        if (rootObj.elements.size > 1 && rootObj.elements[1] is ASN1Sequence) {
            rootObj.elements[1]
        } else {
            null
        }
        ) as? ASN1Sequence
    val algorithmOid = (privateKeyAlgorithm?.elements?.getOrNull(0) as? ASN1ObjectIdentifier)?.oid

    if (algorithmOid == OID.RSA_ENCRYPTION.oid) {
        return verifyParsedPrivateKey(RsaPrivateKey.fromPem(privateBlock), null, requireSigning)
    }

    if (algorithmOid in HYBRID_SIGNING_OIDS) {
        val privKey = try {
            HybridPrivateKey.fromPem(privateBlock, null)
        } catch (e: IllegalArgumentException) {
            if (e.message?.contains("publicKey", ignoreCase = true) == true) {
                throw IllegalArgumentException(
                    "${e.message} If using a PKCS#8 v0 PQ/T private key PEM, include its " +
                        "-----BEGIN PUBLIC KEY----- block, use PKCS#8 v1 OneAsymmetricKey, " +
                        "or paste the JWK representation instead.",
                    e
                )
            }
            throw e
        }
        return verifyParsedPrivateKey(privKey, null, requireSigning)
    }

    val privateKeySeq = if (rootObj.elements.size > 2 && rootObj.elements[2] is ASN1OctetString) {
        val octetString = rootObj.elements[2] as ASN1OctetString
        try {
            ASN1.decode(octetString.value) as? ASN1Sequence ?: rootObj
        } catch (_: Exception) {
            rootObj
        }
    } else {
        rootObj
    }

    var publicKeyBitString: ByteString? = null
    for (element in (rootObj.elements + privateKeySeq.elements)) {
        if (element is ASN1TaggedObject && element.tag == 1) {
            val decoded = try {
                ASN1.decode(element.content)
            } catch (_: Exception) {
                null
            }
            publicKeyBitString = when (decoded) {
                is ASN1BitString -> decoded.value
                is ASN1OctetString -> decoded.value
                else -> if (element.content.isNotEmpty() && element.content[0] == 0.toByte()) {
                    // RFC 5958 OneAsymmetricKey [1] BIT STRING IMPLICIT prefix encodes unused bits count.
                    element.content.substring(1, element.content.size)
                } else {
                    element.content
                }
            }
            break
        }
    }

    if (algorithmOid == OID.EC_PUBLIC_KEY.oid ||
        algorithmOid?.startsWith("1.3.101.") == true ||
        privateBlock.contains("EC PRIVATE KEY")
    ) {
        val curve = when (algorithmOid) {
            OID.EC_PUBLIC_KEY.oid -> {
                val ecCurveOid = privateKeyAlgorithm.elements.getOrNull(1) as? ASN1ObjectIdentifier
                when (ecCurveOid?.oid) {
                    "1.2.840.10045.3.1.7" -> EcCurve.P256
                    "1.3.132.0.34" -> EcCurve.P384
                    "1.3.132.0.35" -> EcCurve.P521
                    "1.3.36.3.3.2.8.1.1.7" -> EcCurve.BRAINPOOLP256R1
                    "1.3.36.3.3.2.8.1.1.9" -> EcCurve.BRAINPOOLP320R1
                    "1.3.36.3.3.2.8.1.1.11" -> EcCurve.BRAINPOOLP384R1
                    "1.3.36.3.3.2.8.1.1.13" -> EcCurve.BRAINPOOLP512R1
                    else -> throw IllegalArgumentException("Unexpected curve OID ${ecCurveOid?.oid}")
                }
            }
            "1.3.101.110" -> EcCurve.X25519
            "1.3.101.111" -> EcCurve.X448
            "1.3.101.112" -> EcCurve.ED25519
            "1.3.101.113" -> EcCurve.ED448
            else -> throw IllegalArgumentException("Unexpected OID $algorithmOid")
        }

        val pubKeyBytes = publicKeyBitString ?: throw IllegalArgumentException(
            "The EC private key PEM does not contain the optional public key structure. " +
                "Include -----BEGIN PUBLIC KEY----- or use JWK format."
        )

        val pubKey = when (curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 ->
                EcPublicKeyDoubleCoordinate.fromUncompressedPointEncoding(curve, pubKeyBytes)
            EcCurve.ED25519,
            EcCurve.X25519,
            EcCurve.ED448,
            EcCurve.X448 ->
                EcPublicKeyOkp(curve, pubKeyBytes)
        }
        return verifyParsedPrivateKey(EcPrivateKey.fromPem(privateBlock, pubKey), null, requireSigning)
    }

    if (algorithmOid in listOf(OID.ML_DSA_44.oid, OID.ML_DSA_65.oid, OID.ML_DSA_87.oid)) {
        val alg = when (algorithmOid) {
            OID.ML_DSA_44.oid -> Algorithm.ML_DSA_44
            OID.ML_DSA_65.oid -> Algorithm.ML_DSA_65
            OID.ML_DSA_87.oid -> Algorithm.ML_DSA_87
            else -> throw IllegalStateException()
        }
        val pubKeyBytes = publicKeyBitString ?: throw IllegalArgumentException(
            "The ML-DSA private key PEM does not contain the public key. " +
                "Include -----BEGIN PUBLIC KEY----- or use JWK format."
        )
        val pubKey = MlDsaPublicKey(alg, pubKeyBytes)
        return verifyParsedPrivateKey(MlDsaPrivateKey.fromPem(privateBlock, pubKey), null, requireSigning)
    }

    if (algorithmOid in listOf(OID.ML_KEM_512.oid, OID.ML_KEM_768.oid, OID.ML_KEM_1024.oid)) {
        val alg = when (algorithmOid) {
            OID.ML_KEM_512.oid -> Algorithm.ML_KEM_512
            OID.ML_KEM_768.oid -> Algorithm.ML_KEM_768
            OID.ML_KEM_1024.oid -> Algorithm.ML_KEM_1024
            else -> throw IllegalStateException()
        }
        val pubKeyBytes = publicKeyBitString ?: throw IllegalArgumentException(
            "The ML-KEM private key PEM does not contain the public key. " +
                "Include -----BEGIN PUBLIC KEY----- or use JWK format."
        )
        val pubKey = MlKemPublicKey(alg, pubKeyBytes)
        return verifyParsedPrivateKey(MlKemPrivateKey.fromPem(privateBlock, pubKey), null, requireSigning)
    }

    throw IllegalArgumentException("Unsupported private key format or algorithm: $algorithmOid")
}

/**
 * Parses a [PrivateKey] from either JSON Web Key (`{...}`) or PEM input, cryptographically
 * verifying correspondence against [expectedPublicKey] (or self-consistency when null).
 */
internal suspend fun parsePrivateKeyWithPublicKey(
    keyInput: String,
    expectedPublicKey: PublicKey? = null,
    requireSigning: Boolean = false
): PrivateKey {
    val trimmed = keyInput.trim()
    require(trimmed.isNotEmpty()) { "Private key input cannot be blank." }

    if (trimmed.startsWith("{")) {
        val jwk = Json.parseToJsonElement(trimmed).jsonObject
        val privateKey = PrivateKey.fromJwk(jwk)
        return verifyParsedPrivateKey(privateKey, expectedPublicKey, requireSigning)
    }
    return parsePrivateKeyFromPemWithPublicKey(trimmed, expectedPublicKey, requireSigning)
}

/** Returns a concise display label describing the family of [publicKey]. */
internal fun keyFamilyDisplayName(publicKey: PublicKey): String = when (publicKey) {
    is EcPublicKey -> "Elliptic Curve (${publicKey.curve.name})"
    is RsaPublicKey -> "RSA (${publicKey.modulus.size * 8}-bit)"
    is MlDsaPublicKey -> "ML-DSA (Post-Quantum Signature)"
    is HybridPublicKey -> "PQ/T Hybrid Signature (${publicKey.algorithm.name})"
    is MlKemPublicKey -> "ML-KEM (Post-Quantum KEM)"
    is HybridKemPublicKey -> "PQ/T Hybrid KEM (${publicKey.algorithm.name})"
}

/** Returns a concise display label describing the family of [privateKey]. */
internal fun keyFamilyDisplayName(privateKey: PrivateKey): String = when (privateKey) {
    is EcPrivateKey -> "Elliptic Curve (${privateKey.curve.name})"
    is RsaPrivateKey -> "RSA (${privateKey.publicKey.modulus.size * 8}-bit)"
    is MlDsaPrivateKey -> "ML-DSA (Post-Quantum Signature)"
    is HybridPrivateKey -> "PQ/T Hybrid Signature (${privateKey.algorithm.name})"
    is MlKemPrivateKey -> "ML-KEM (Post-Quantum KEM)"
    is HybridKemPrivateKey -> "PQ/T Hybrid KEM (${privateKey.algorithm.name})"
}

/**
 * Formats [publicKey] into PEM, JWK, COSE hex, and CDN strings, recording reasons
 * for any representation that is unsupported for the key's algorithm.
 */
internal suspend fun formatPublicKeyForDisplay(publicKey: PublicKey): FormattedKeyRepresentations {
    var pem: String? = null
    var pemReason: String? = null
    try {
        pem = publicKey.toPem()
    } catch (e: UnsupportedOperationException) {
        pemReason = e.message ?: "PEM / SubjectPublicKeyInfo export is not defined for this key type."
    }

    var jwk: JsonObject? = null
    var jwkPretty: String? = null
    var jwkReason: String? = null
    try {
        jwk = publicKey.toJwk()
        jwkPretty = prettyJson.encodeToString(JsonObject.serializer(), jwk)
    } catch (e: UnsupportedOperationException) {
        jwkReason = e.message ?: "JWK export is not supported for this key type."
    }

    var coseKey: CoseKey? = null
    var coseHex: String? = null
    var cdn: String? = null
    var coseReason: String? = null
    try {
        coseKey = publicKey.toCoseKey()
        val dataItem = coseKey.toDataItem()
        coseHex = Cbor.encode(dataItem).toHex()
        cdn = Cdn.encode(dataItem, CdnGeneratorOptions.Pretty)
    } catch (e: UnsupportedOperationException) {
        coseReason = e.message ?: "COSE Key export is not supported for this key type."
    }

    return FormattedKeyRepresentations(
        pem = pem,
        pemUnavailableReason = pemReason,
        jwk = jwk,
        jwkPretty = jwkPretty,
        jwkUnavailableReason = jwkReason,
        coseKey = coseKey,
        coseHex = coseHex,
        cdn = cdn,
        coseUnavailableReason = coseReason
    )
}

/**
 * Formats [privateKey] into PEM, JWK, COSE hex, and CDN strings, recording reasons
 * for any representation that is unsupported (e.g. WebCrypto component-backed Hybrid KEM
 * keys where `hasSeed == false`).
 */
internal fun formatPrivateKeyForDisplay(privateKey: PrivateKey): FormattedKeyRepresentations {
    var pem: String? = null
    var pemReason: String? = null
    try {
        pem = privateKey.toPem()
    } catch (e: UnsupportedOperationException) {
        pemReason = e.message ?: "PEM / PKCS#8 export is not supported for this key type."
    }

    var jwk: JsonObject? = null
    var jwkPretty: String? = null
    var jwkReason: String? = null
    try {
        jwk = privateKey.toJwk()
        jwkPretty = prettyJson.encodeToString(JsonObject.serializer(), jwk)
    } catch (e: UnsupportedOperationException) {
        jwkReason = e.message ?: "JWK export is not supported for this key."
    }

    var coseKey: CoseKey? = null
    var coseHex: String? = null
    var cdn: String? = null
    var coseReason: String? = null
    try {
        coseKey = privateKey.toCoseKey()
        val dataItem = coseKey.toDataItem()
        coseHex = Cbor.encode(dataItem).toHex()
        cdn = Cdn.encode(dataItem, CdnGeneratorOptions.Pretty)
    } catch (e: UnsupportedOperationException) {
        coseReason = e.message ?: "COSE Key export is not supported for this key."
    }

    return FormattedKeyRepresentations(
        pem = pem,
        pemUnavailableReason = pemReason,
        jwk = jwk,
        jwkPretty = jwkPretty,
        jwkUnavailableReason = jwkReason,
        coseKey = coseKey,
        coseHex = coseHex,
        cdn = cdn,
        coseUnavailableReason = coseReason
    )
}
