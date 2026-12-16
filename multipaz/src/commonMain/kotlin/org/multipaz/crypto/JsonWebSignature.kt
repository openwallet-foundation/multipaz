package org.multipaz.crypto

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.securearea.KeyInvalidatedException
import org.multipaz.securearea.KeyLockedException
import org.multipaz.prompt.Reason
import org.multipaz.securearea.SecureArea
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.coroutines.cancellation.CancellationException

/**
 * JSON Web Signature support
 */
object JsonWebSignature {
    /**
     * Sign a claims set.
     *
     * Use [org.multipaz.webtoken.buildJwt] instead.
     *
     * @param key the key to sign with.
     * @param signatureAlgorithm a fully-specified signature algorithm to use.
     * @param claimsSet the claims set.
     * @param type the value to put in the "typ" header parameter or `null`.
     * @param x5c the certificate chain to put in the "x5c" header parameter or `null`.
     * @return the compact serialization with the JWS.
     * @throws IllegalArgumentException if the signature algorithm is not fully specified.
     * @throws IllegalStateException if [key] has been destroyed.
     */
    @Deprecated("Use org.multipaz.jwt.buildJwt instead")
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun sign(
        key: EcPrivateKey,
        signatureAlgorithm: Algorithm,
        claimsSet: JsonObject,
        type: String?,
        x5c: X509CertChain?
    ): String {
        require(signatureAlgorithm.fullySpecified) {
            "signatureAlgorithm must be fully specified"
        }
        val headerStr = buildJsonObject {
            put("alg", JsonPrimitive(signatureAlgorithm.joseAlgorithmIdentifier!!))
            type?.let { put("typ", JsonPrimitive(it)) }
            x5c?.let { put("x5c", x5c.toX5c(excludeRoot = true)) }
        }.toString().encodeToByteArray().toBase64Url()
        val bodyStr = claimsSet.toString().encodeToByteArray().toBase64Url()
        val toBeSigned = "$headerStr.$bodyStr".encodeToByteArray()

        val signature = Crypto.sign(
            key = key,
            signatureAlgorithm = signatureAlgorithm,
            message = toBeSigned
        )
        val signatureStr = signature.toCoseEncoded().withUnsafeByteArray { it.toBase64Url() }
        return "$headerStr.$bodyStr.$signatureStr"
    }

    /**
     * Sign a claims set using a [SecureArea].
     *
     * Use [org.multipaz.webtoken.buildJwt] instead.
     *
     * @param secureArea the [SecureArea] for the key to sign with.
     * @param alias the alias for key to sign with.
     * @param unlockReason the reason for unlocking.
     * @param claimsSet the claims set.
     * @param type the value to put in the "typ" header parameter or `null`.
     * @param x5c the certificate chain to put in the "x5c" header parameter or `null`.
     * @return the compact serialization of the JWS.
     * @throws IllegalArgumentException if no key with the given alias exists or algorithm is incompatible.
     * @throws KeyLockedException if the key needs unlocking.
     * @throws KeyInvalidatedException if the key is no longer usable.
     */
    @Deprecated("Use org.multipaz.jwt.buildJwt instead")
    @Throws(
        IllegalArgumentException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun sign(
        secureArea: SecureArea,
        alias: String,
        unlockReason: Reason,
        claimsSet: JsonObject,
        type: String?,
        x5c: X509CertChain?
    ): String {
        val headerStr = buildJsonObject {
            put("alg", JsonPrimitive(secureArea.getKeyInfo(alias).algorithm.joseAlgorithmIdentifier!!))
            type?.let { put("typ", JsonPrimitive(it)) }
            x5c?.let { put("x5c", x5c.toX5c(excludeRoot = true)) }
        }.toString().encodeToByteArray().toBase64Url()
        val bodyStr = claimsSet.toString().encodeToByteArray().toBase64Url()
        val toBeSigned = "$headerStr.$bodyStr".encodeToByteArray()

        val signature = secureArea.sign(
            alias = alias,
            dataToSign = toBeSigned,
            unlockReason = unlockReason
        )
        val signatureStr = signature.toCoseEncoded().withUnsafeByteArray { it.toBase64Url() }
        return "$headerStr.$bodyStr.$signatureStr"
    }

    /**
     * Verify the signature of a JWS.
     *
     * @param jws the compact serialization of the JWS.
     * @param publicKey the key to use for verification
     * @throws IllegalArgumentException if the JWS is malformed or contains invalid or unsupported
     *   critical (`crit`) header parameters.
     * @throws SignatureVerificationException if the signature check fails.
     */
    @Throws(
        IllegalArgumentException::class,
        SignatureVerificationException::class,
        CancellationException::class
    )
    suspend fun verify(
        jws: String,
        publicKey: PublicKey
    ) {
        try {
            val splits = jws.split(".")
            require(splits.size == 3) { "Malformed JWS" }
            val (headerStr, bodyStr, signatureStr) = splits
            val headerObj = Json.decodeFromStringBounded(
                JsonObject.serializer(),
                headerStr.fromBase64Url().decodeToString()
            )
            validateCriticalHeaders(headerObj)
            val toBeVerified = "$headerStr.$bodyStr".encodeToByteArray()
            val algElement = headerObj["alg"] as? JsonPrimitive
            require(algElement != null && algElement.isString) {
                "JWS 'alg' header parameter must be a string"
            }
            val algorithm = Algorithm.fromJoseAlgorithmIdentifier(algElement.content)
            when (publicKey) {
                is EcPublicKey -> {
                    val signature = EcSignature.fromCoseEncoded(
                        signatureStr.fromBase64Url().wrapAsByteStringUnsafe()
                    )
                    Crypto.checkSignature(
                        publicKey = publicKey,
                        message = toBeVerified,
                        algorithm = algorithm,
                        signature = signature
                    )
                }
                is RsaPublicKey -> {
                    val signature = RsaSignature(signatureStr.fromBase64Url().wrapAsByteStringUnsafe())
                    Crypto.checkSignature(
                        publicKey = publicKey,
                        message = toBeVerified,
                        algorithm = algorithm,
                        signature = signature
                    )
                }
                is MlDsaPublicKey -> {
                    val signature = MlDsaSignature(signatureStr.fromBase64Url().wrapAsByteStringUnsafe())
                    Crypto.checkSignature(
                        publicKey = publicKey,
                        message = toBeVerified,
                        algorithm = algorithm,
                        signature = signature
                    )
                }
                is HybridPublicKey -> {
                    val signature = HybridSignature(signatureStr.fromBase64Url().wrapAsByteStringUnsafe())
                    Crypto.checkSignature(
                        publicKey = publicKey,
                        message = toBeVerified,
                        algorithm = algorithm,
                        signature = signature
                    )
                }
                is MlKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with ML-KEM key")
                is HybridKemPublicKey ->
                    throw IllegalArgumentException("Cannot verify signature with hybrid KEM key")
            }
        } catch (e: SerializationException) {
            throw IllegalArgumentException("Malformed JWS", e)
        }
    }

    /**
     * Information about a JSON Web Signature.
     *
     * @property claimsSet the claims set being signed.
     * @property type the value of the `typ` header element or `null`.
     * @property x5c the certificate chain in the `x5c` header element or `null`.
     */
    data class JwsInfo(
        val claimsSet: JsonObject,
        val type: String?,
        val x5c: X509CertChain?
    )

    /**
     * Get information about a JWS.
     *
     * @param jws the compact serialization of the JWS.
     * @return a [JwsInfo] with information about the JWS.
     * @throws IllegalArgumentException if the JWS is malformed.
     */
    @Throws(IllegalArgumentException::class)
    fun getInfo(jws: String): JwsInfo {
        val splits = jws.split(".")
        require(splits.size == 3) { "Malformed JWS" }
        val (headerStr, bodyStr, _) = splits
        val headerObj = Json.decodeFromStringBounded(
            JsonObject.serializer(),
            headerStr.fromBase64Url().decodeToString()
        )
        val claimsObj = Json.decodeFromStringBounded(
            JsonObject.serializer(),
            bodyStr.fromBase64Url().decodeToString()
        )
        val type = headerObj["typ"]?.let { typElem ->
            val prim = typElem as? JsonPrimitive
            require(prim != null && prim.isString) {
                "JWS 'typ' header parameter must be a string"
            }
            prim.content
        }
        return JwsInfo(
            claimsSet = claimsObj,
            type = type,
            x5c = headerObj["x5c"]?.let { X509CertChain.fromX5c(it) }
        )
    }

    internal val STANDARD_JWS_HEADER_PARAMETERS = setOf(
        "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit"
    )

    internal val STANDARD_JWE_HEADER_PARAMETERS = STANDARD_JWS_HEADER_PARAMETERS + setOf(
        "enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c"
    )

    /**
     * Validates the RFC 7515 Section 4.1.11 / RFC 7516 Section 4.1.13 `crit` (Critical)
     * Header Parameter in a JOSE Protected Header.
     *
     * @param header the decoded JOSE Protected Header JSON object.
     * @param standardParameters standard JOSE/JWA header parameter names that must not appear
     *   in `crit`.
     * @param supportedCriticalHeaders extension header parameter names understood and supported
     *   by the recipient (defaults to empty).
     * @throws IllegalArgumentException if `crit` is malformed or lists any unsupported extension.
     */
    internal fun validateCriticalHeaders(
        header: JsonObject,
        standardParameters: Set<String> = STANDARD_JWS_HEADER_PARAMETERS,
        supportedCriticalHeaders: Set<String> = emptySet(),
    ) {
        val critElement = header["crit"] ?: return
        require(critElement is JsonArray) {
            "JOSE 'crit' header parameter must be a JSON array"
        }
        require(critElement.isNotEmpty()) {
            "JOSE 'crit' header parameter must not be empty"
        }
        val seen = mutableSetOf<String>()
        for (item in critElement) {
            require(item is JsonPrimitive && item.isString && item.content.isNotEmpty()) {
                "JOSE 'crit' header parameter must contain only non-empty strings"
            }
            val paramName = item.content
            require(seen.add(paramName)) {
                "Duplicate header parameter '$paramName' in JOSE 'crit' header"
            }
            require(paramName !in standardParameters) {
                "Standard JOSE header parameter '$paramName' must not be listed in 'crit'"
            }
            require(paramName in header) {
                "Critical header parameter '$paramName' is listed in 'crit' but not present in header"
            }
            require(paramName in supportedCriticalHeaders) {
                "Unsupported critical header parameter '$paramName' in JOSE 'crit' header"
            }
        }
    }
}
