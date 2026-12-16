package org.multipaz.sdjwt

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlin.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.util.checkJsonNestingDepth
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toNumericDateInstant


/**
 * A SD-JWT+KB according to [RFC 9901](https://datatracker.ietf.org/doc/rfc9901/).
 *
 * When a [SdJwtKb] instance is initialized, cursory checks on the provided string with compact serialization
 * are performed. Full verification of the SD-JWT+KB can be done using the [verify] method.
 *
 * A wallet can create an instance of this class by using one of the [SdJwt.present] methods and can then send
 * [compactSerialization] to a verifier via e.g. OpenID4VP.
 *
 * This class is immutable.
 *
 * @property compactSerialization the compact serialization of the SD-JWT+KB.
 * @property sdJwt The SD-JWT part of the SD-JWT+KB.
 * @throws IllegalArgumentException if the given compact serialization is malformed.
 */
class SdJwtKb private constructor(
    val compactSerialization: String,
    val sdJwt: SdJwt,
    private val kbHeader: String,
    private val kbBody: String,
    private val kbSignature: String
) {
    /**
     * The header of the Key Binding JWT.
     */
    val jwtHeader: JsonObject by lazy {
        Json.decodeFromStringBounded(JsonObject.serializer(), kbHeader.fromBase64Url().decodeToString())
    }

    /**
     * The body of the SD-JWT+KB.
     *
     * This contains the claims signed by the device-bound key.
     */
    val jwtBody: JsonObject by lazy {
        Json.decodeFromStringBounded(JsonObject.serializer(), kbBody.fromBase64Url().decodeToString())
    }

    /**
     * Verifies a SD-JWT+KB according to Section 7.3 of the SD-JWT specification.
     *
     * Note that per Section 7.3 of RFC 9901, the returned JSON object is the Processed SD-JWT
     * Payload containing only the Issuer-signed claims (with Disclosures resolved). The
     * device-signed claims in the Key Binding JWT (such as `nonce`, `aud`, `iat`, and any
     * transaction response claims) are not included in this returned payload and must be
     * retrieved separately from [jwtBody].
     *
     * @param issuerKey the issuer's key to use for verification.
     * @param checkNonce a function to check that the nonce in the KB JWT is as expected.
     * @param checkAudience a function to check that the audience in the KB JWT is as expected.
     * @param checkCreationTime a function to check that the creation time in the KB JWT is as expected.
     * @param transactionData transaction data that was sent with the request.
     * @return the processed SD-JWT payload.
     * @throws SignatureVerificationException if the issuer signature or key-binding signature failed to validate.
     * @throws IllegalStateException if [checkNonce], [checkAudience], or [checkCreationTime] returns false,
     *   if transaction data verification fails, or if [transactionData] contains a delegating
     *   transaction type that requires a [DelegatedSdJwt] presentation.
     */
    suspend fun verify(
        issuerKey: PublicKey,
        checkNonce: (nonce: String) -> Boolean,
        checkAudience: (audience: String) -> Boolean,
        checkCreationTime: (creationTime: Instant) -> Boolean,
        transactionData: List<TransactionData<*>> = listOf()
    ): JsonObject {
        val kbKey = sdJwt.kbKey
            ?: throw IllegalStateException("SD-JWT does not contain a key-binding key in 'cnf'")
        verifyKbJwt(
            kbKey = kbKey,
            checkNonce = checkNonce,
            checkAudience = checkAudience,
            checkCreationTime = checkCreationTime,
            transactionData = transactionData,
        )
        return sdJwt.verify(issuerKey)
    }

    /**
     * Verifies the Key Binding JWT portion of this [SdJwtKb] against [kbKey], checking `typ`,
     * signature, `sd_hash`, `nonce`, `aud`, `iat`, and [transactionData].
     */
    internal suspend fun verifyKbJwt(
        kbKey: PublicKey,
        checkNonce: (nonce: String) -> Boolean,
        checkAudience: (audience: String) -> Boolean,
        checkCreationTime: (creationTime: Instant) -> Boolean,
        transactionData: List<TransactionData<*>> = emptyList(),
        transactionContext: SdJwtTransactionContext = SdJwtTransactionContext.PLAIN_KB,
    ) {
        val typHeader = (jwtHeader["typ"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (typHeader != "kb+jwt") {
            throw IllegalStateException("KB-JWT header 'typ' must be 'kb+jwt', got '$typHeader'")
        }
        try {
            JsonWebSignature.verify("$kbHeader.$kbBody.$kbSignature", kbKey)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw SignatureVerificationException("Error validating KB signature", e)
        }

        val compactSerializationWithoutKB = compactSerialization.substringBeforeLast("~") + "~"
        val expectedSdHash = Crypto.digest(sdJwt.digestAlg, compactSerializationWithoutKB.encodeToByteString()).toBase64Url()
        val sdHash = (jwtBody["sd_hash"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw IllegalStateException("Missing or invalid 'sd_hash' claim in KB-JWT")
        if (expectedSdHash != sdHash) {
            throw IllegalStateException("Error validating KB body - sd_hash didn't match")
        }

        val nonce = (jwtBody["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw IllegalStateException("Missing or invalid 'nonce' claim in KB-JWT")
        if (!checkNonce(nonce)) {
            throw IllegalStateException("Failed verification of nonce")
        }
        val audience = (jwtBody["aud"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw IllegalStateException("Missing or invalid 'aud' claim in KB-JWT")
        if (!checkAudience(audience)) {
            throw IllegalStateException("Failed verification of audience")
        }
        val creationTime = jwtBody["iat"]?.toNumericDateInstant("iat")
            ?: throw IllegalStateException("Missing 'iat' claim in KB-JWT")
        if (!checkCreationTime(creationTime)) {
            throw IllegalStateException("Failed verification of creationTime")
        }

        verifySdJwtTransactionData(jwtBody, transactionData, transactionContext)
    }

    companion object {
        /**
         * Creates a [SdJwtKb] from compact serialization.
         *
         * @param compactSerialization the compact serialization of the SD-JWT.
         * @return a [SdJwtKb] instance.
         * @throws IllegalArgumentException if the compact serialization is malformed or exceeds the
         *   maximum JSON nesting depth.
         */
        suspend fun fromCompactSerialization(compactSerialization: String): SdJwtKb {
            if (compactSerialization.endsWith('~')) {
                throw IllegalArgumentException("Given compact serialization appears to be a SD-JWT, not SD-JWT+KB")
            }
            val lastTilde = compactSerialization.lastIndexOf('~')
            val sdJwtCompactSerialization = compactSerialization.take(lastTilde + 1)
            val kbJwt = compactSerialization.substring(lastTilde + 1, compactSerialization.length)

            val sdJwt = SdJwt.fromCompactSerialization(sdJwtCompactSerialization)

            val kbJwtSplits = kbJwt.split(".")
            if (kbJwtSplits.size != 3) {
                throw IllegalArgumentException("KB-JWT in SD-JWT+KB didn't consist of three parts: $kbJwt")
            }
            checkJsonNestingDepth(kbJwtSplits[0].fromBase64Url().decodeToString())
            checkJsonNestingDepth(kbJwtSplits[1].fromBase64Url().decodeToString())
            return SdJwtKb(
                compactSerialization = compactSerialization,
                sdJwt = sdJwt,
                kbHeader = kbJwtSplits[0],
                kbBody = kbJwtSplits[1],
                kbSignature = kbJwtSplits[2]
            )
        }
    }
}

/**
 * Verification context for checking transaction data inside an SD-JWT Key Binding JWT or `KB-SD-JWT`.
 */
internal enum class SdJwtTransactionContext {
    PLAIN_KB,
    DELEGATED_KB,
    DELEGATED_TERMINAL_HOP,
}

/**
 * Verifies transaction data claims (either ISO/IEC 18013-5 response claims or OpenID4VP
 * `transaction_data_hashes` / `transaction_data_hashes_alg`) in a Key Binding JWT or KB-SD-JWT
 * body against [transactionData].
 */
internal suspend fun verifySdJwtTransactionData(
    jwtBody: JsonObject,
    transactionData: List<TransactionData<*>>,
    transactionContext: SdJwtTransactionContext = SdJwtTransactionContext.PLAIN_KB,
) {
    val hasIso18013_5 = transactionData.any { it.protocol == TransactionProtocol.ISO_18013_5 }
    val hasOpenId4Vp = transactionData.any { it.protocol == TransactionProtocol.OPENID4VP }
    if (hasIso18013_5 && hasOpenId4Vp) {
        throw IllegalStateException("Cannot mix ISO 18013-5 and OpenID4VP transaction data in one presentation")
    }
    val delegatingTypes = transactionData.filter { it.type.delegates }.map { it.type }.distinct()
    if (delegatingTypes.isNotEmpty()) {
        when (transactionContext) {
            SdJwtTransactionContext.PLAIN_KB -> throw IllegalStateException(
                "Transaction type '${delegatingTypes.first().identifier}' requires a Delegated SD-JWT presentation"
            )
            SdJwtTransactionContext.DELEGATED_KB -> throw IllegalStateException(
                "Transaction type '${delegatingTypes.first().identifier}' must be answered by a terminal " +
                    "KB-SD-JWT delegation hop, not a trailing KB-JWT"
            )
            SdJwtTransactionContext.DELEGATED_TERMINAL_HOP -> check(delegatingTypes.size <= 1) {
                "At most one transaction type may request a delegation"
            }
        }
    }
    if (hasIso18013_5) {
        if (jwtBody["transaction_data_hashes"] != null) {
            throw IllegalStateException("Unexpected 'transaction_data_hashes' in ISO 18013-5 presentation")
        }
        for (transaction in transactionData) {
            val claimElem = jwtBody[transaction.type.kbJwtResponseClaimName]
            val responseClaims = if (claimElem == null) {
                emptyMap()
            } else {
                claimElem as? JsonObject
                    ?: throw IllegalStateException(
                        "Invalid '${transaction.type.kbJwtResponseClaimName}' claim in presentation"
                    )
            }
            transaction.verifySdJwtResponse(responseClaims)
        }
        return
    }
    val hashes = jwtBody["transaction_data_hashes"]
    if (hashes == null) {
        if (transactionData.isNotEmpty()) {
            throw IllegalStateException("Transaction data was not processed")
        }
        return
    }
    val hashesArray = hashes as? JsonArray
        ?: throw IllegalStateException("Invalid 'transaction_data_hashes'")
    if (hashesArray.size != transactionData.size) {
        if (transactionData.isEmpty()) {
            throw IllegalStateException("Unexpected 'transaction_data_hashes'")
        } else {
            throw IllegalStateException("Unexpected 'transaction_data_hashes' size")
        }
    }
    val hashAlgorithm = try {
        jwtBody["transaction_data_hashes_alg"]?.let { algElem ->
            val algStr = (algElem as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalStateException("Unknown or invalid transaction data hash algorithm")
            Algorithm.fromHashAlgorithmIdentifier(algStr)
        } ?: Algorithm.SHA256
    } catch (err: IllegalArgumentException) {
        throw IllegalStateException("Unknown or invalid transaction data hash algorithm", err)
    }
    for (transaction in transactionData) {
        val allowedAlgorithms = transaction.hashAlgorithms ?: listOf(Algorithm.SHA256)
        if (hashAlgorithm !in allowedAlgorithms) {
            throw IllegalStateException(
                "Transaction data hash algorithm '${hashAlgorithm.hashAlgorithmName}' is not allowed for " +
                    "transaction type '${transaction.type.identifier}'"
            )
        }
    }
    transactionData.zip(hashesArray).forEach { (transaction, hash) ->
        if (hash !is JsonPrimitive || !hash.isString) {
            throw IllegalStateException("Invalid transaction data hash value")
        }
        val responseHash = try {
            hash.content.fromBase64Url()
        } catch (err: IllegalArgumentException) {
            throw IllegalStateException("Invalid transaction data hash value", err)
        }
        if (transaction.computeHash(hashAlgorithm) != responseHash) {
            throw IllegalStateException("Transaction data hash mismatch")
        }
    }
}
