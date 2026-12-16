package org.multipaz.webtoken

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.util.toBase64Url
import org.multipaz.util.withUnsafeByteArray
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant

/**
 * Creates a JWT message signed with the given key.
 *
 * JWT header contains type (`typ`), signature algorithm (`alg`) and, unless the key is
 * [AsymmetricKey.Anonymous], key identification (either `kid` or `x5c`). The body of the JWT will
 * have issuance time (`iat`) and optionally expiration time (`exp`), unless [creationTime] is
 * set to [Instant.DISTANT_PAST]
 *
 * @param type JWT type
 * @param key private key to sign JWT and provide key identifying information in the JWT header
 * @param header JSON object builder block to provide additional header fields
 * @param creationTime JWT issuance timestamp (`iat`)
 * @param expiresIn validity duration for the JWT (if any)
 * @param builderAction JSON object builder block for JWT body
 * @return signed JWT (compact serialization)
 */
suspend fun buildJwt(
    type: String,
    key: AsymmetricKey,
    header: suspend JsonObjectBuilder.() -> Unit = {},
    creationTime: Instant = Clock.System.now(),
    expiresIn: Duration? = null,
    builderAction: suspend JsonObjectBuilder.() -> Unit
): String {
    val head = buildHeader(type, key, header)
    val payload = buildPayload(creationTime, expiresIn, builderAction)

    val message = "$head.$payload"
    val signature = key.sign(message.encodeToByteArray()).toCoseEncoded().withUnsafeByteArray {
        it.toBase64Url()
    }

    return "$message.$signature"
}

/**
 * Creates a JWT message signed with the multiple keys.
 *
 * JWT headers contains type (`typ`), signature algorithm (`alg`) and, unless the keys are
 * [AsymmetricKey.Anonymous], key identification (either `kid` or `x5c`). The body of the JWT will
 * have issuance time (`iat`) and optionally expiration time (`exp`), unless [creationTime] is
 * set to [Instant.DISTANT_PAST]
 *
 * @param type JWT type
 * @param keys list of the private keys to sign JWT and provide key identifying information
 *  in the JWT header
 * @param header JSON object builder block to provide additional header fields
 * @param creationTime JWT issuance timestamp (`iat`)
 * @param expiresIn validity duration for the JWT (if any)
 * @param builderAction JSON object builder block for JWT body
 * @return signed JWT (JSON object)
 */
suspend fun buildMultisignedJwt(
    type: String,
    keys: List<AsymmetricKey>,
    header: suspend JsonObjectBuilder.(index: Int) -> Unit = {},
    creationTime: Instant = Clock.System.now(),
    expiresIn: Duration? = null,
    builderAction: suspend JsonObjectBuilder.() -> Unit
): JsonObject {
    val payload = buildPayload(creationTime, expiresIn, builderAction)

    val signatures = keys.withIndex().map { (index, key) ->
        val head = buildHeader(type, key) { header.invoke(this, index) }
        val message = "$head.$payload"
        val signature = key.sign(message.encodeToByteArray())
        buildJsonObject {
            put("protected", head)
            put("signature", signature.toCoseEncoded().withUnsafeByteArray { it.toBase64Url() })
        }
    }

    return buildJsonObject {
        put("payload", payload)
        put("signatures", JsonArray(signatures))
    }
}

private suspend fun buildHeader(
    type: String,
    key: AsymmetricKey,
    builderAction: suspend JsonObjectBuilder.() -> Unit
): String = buildJsonObject {
    put("typ", type)
    key.addToJwtHeader(this)
    builderAction.invoke(this)
}.toString().encodeToByteArray().toBase64Url()

private suspend fun buildPayload(
    creationTime: Instant,
    expiresIn: Duration?,
    builderAction: suspend JsonObjectBuilder.() -> Unit
): String = buildJsonObject {
    if (creationTime != Instant.DISTANT_PAST) {
        expiresIn?.let {
            put("exp", (creationTime + expiresIn).epochSeconds)
        }
        put("iat", creationTime.epochSeconds)
    }
    builderAction.invoke(this)
}.toString().encodeToByteArray().toBase64Url()

private fun AsymmetricKey.addToJwtHeader(header: JsonObjectBuilder) {
    val alg = algorithm.joseAlgorithmIdentifier
        ?: (publicKey as? EcPublicKey)?.curve?.defaultSigningAlgorithmFullySpecified?.joseAlgorithmIdentifier
        ?: throw IllegalArgumentException("Algorithm has no JOSE algorithm identifier: $algorithm")
    header.put(key = "alg", value = alg)
    when (this) {
        is AsymmetricKey.X509CertifiedSecureAreaBased,
        is AsymmetricKey.X509CertifiedExplicit -> header.put("x5c", certChain.toX5c(excludeRoot = true))
        is AsymmetricKey.NamedExplicit,
        is AsymmetricKey.NamedSecureAreaBased -> header.put("kid", keyId)
        is AsymmetricKey.AnonymousExplicit,
        is AsymmetricKey.AnonymousSecureAreaBased -> {}
    }
}
