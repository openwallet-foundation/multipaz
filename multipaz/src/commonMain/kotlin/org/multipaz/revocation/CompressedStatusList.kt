package org.multipaz.revocation

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.cbor.putCborMap
import org.multipaz.cose.Cose
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.X509Cert
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.webtoken.buildJwt
import org.multipaz.webtoken.validateJwt
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromBase64Url
import org.multipaz.util.wrapAsByteStringUnsafe
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.toNumericDateInstant
import org.multipaz.util.zlibInflate
import org.multipaz.webtoken.buildCwt
import org.multipaz.webtoken.validateCwt
import org.multipaz.webtoken.WebTokenClaim
import org.multipaz.webtoken.WebTokenClaim.Companion.get
import org.multipaz.webtoken.WebTokenClaim.Companion.put
import org.multipaz.webtoken.trustedRootCertificateChainValidator
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Status list as defined in
 * [OAuth Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
 * in the compressed form.
 *
 * Use this (compressed) form of the list to serve status list requests in JWT (and CBOR in the
 * future) format.
 *
 * @param bitsPerItem number of bits per status code, must be 1, 2, 4, or 8
 * @param compressedStatusList status values packed as an array and compressed as defined by the
 *        spec above
 * @param creationTime time of the status list creation, useful to determine freshness when
 *        the status list is served through HTTP in one of its serialized forms.
 * @param expirationTime when this status list expires
 * @property aggregationUri optional URI of a revocation list aggregation endpoint (`aggregation_uri`).
 */
@CborSerializable(typeId = "statusList")
class CompressedStatusList(
    val bitsPerItem: Int,
    internal val compressedStatusList: ByteString,
    override val creationTime: Instant = Clock.System.now(),
    override val expirationTime: Instant = creationTime + 20.minutes,
    override val aggregationUri: String? = null,
): RevocationData() {
    init {
        require(bitsPerItem == 1 || bitsPerItem == 2 || bitsPerItem == 4 || bitsPerItem == 8)
        require(aggregationUri == null || aggregationUri.isNotBlank()) {
            "Status List: 'aggregation_uri' must not be blank"
        }
    }

    /**
     * Creates JWT serialization of the status list.
     *
     * @param key key that is used to sign JWT
     * @param subject value for `sub` claim in JWT
     * @return signed JWT that represents this status list
     */
    suspend fun serializeAsJwt(
        key: AsymmetricKey,
        subject: String,
    ) = buildJwt(
        key = key,
        type = "statuslist+jwt",
        creationTime = creationTime,
        expiresIn = expirationTime - creationTime
    ) {
        put("sub", subject)
        putJsonObject("status_list") {
            put("bits", bitsPerItem)
            put("lst", compressedStatusList.toBase64Url())
            aggregationUri?.let { put("aggregation_uri", it) }
        }
        put("ttl", (expirationTime - creationTime).inWholeSeconds)
    }

    /**
     * Creates CWT serialization of the status list.
     *
     * @param key key that is used to sign CWT
     * @param subject value for `sub` claim in CWT
     * @return signed CWT that represents this status list
     */
    suspend fun serializeAsCwt(
        key: AsymmetricKey,
        subject: String
    ): ByteArray = buildCwt(
        key = key,
        type = "application/statuslist+cwt",
        creationTime = creationTime,
        expiresIn = expirationTime - creationTime
    ) {
        put(WebTokenClaim.Sub, subject)
        putCborMap(STATUS_LIST_CLAIM) {
            put("bits", bitsPerItem)
            put("lst", compressedStatusList)
            aggregationUri?.let { put("aggregation_uri", it) }
        }
        put(TTL_CLAIM, (expirationTime - creationTime).inWholeSeconds)
    }.toByteArray()

    /**
     * Creates decompressed form of this status list.
     *
     * @param maxSize maximum allowed uncompressed size in bytes. Defaults to
     *   [DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @return the decompressed [StatusList].
     * @throws IllegalArgumentException if [maxSize] is negative, decompression fails,
     *   or the decompressed status list exceeds [maxSize] bytes.
     */
    suspend fun decompress(maxSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE): StatusList {
        return StatusList(bitsPerItem, compressedStatusList.zlibInflate(maxSize = maxSize).toByteArray())
    }

    companion object {
        private const val STATUS_LIST_CLAIM = 65533L
        private const val TTL_CLAIM = 65534L

        /**
         * Default maximum allowed decompressed size in bytes for a [StatusList] bit array (16 MiB).
         */
        const val DEFAULT_MAX_DECOMPRESSED_SIZE: Int = 16 * 1024 * 1024

        /**
         * Parses and validates JWT that holds the status list.
         *
         * @param jwt status list JWT representation
         * @param trustedRootCert root certificate to check JWT signature
         * @param checks additional checks for JWT validation
         * @param atTime time instant to check for expiration
         * @param maxValidity maximum JWT validity duration to accept
         * @param fetchedAt retrieval time used to compute TTL-based expiration when `ttl` is present
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [jwt] cannot be parsed as JWT status list
         * @throws InvalidRequestException when JWT validation fails
         */
        suspend fun fromJwt(
            jwt: String,
            trustedRootCert: X509Cert,
            checks: Map<WebTokenCheck, String> = mapOf(),
            atTime: Instant = Clock.System.now(),
            maxValidity: Duration = 365.days,
            fetchedAt: Instant = atTime,
        ): CompressedStatusList {
            val body = validateJwt(
                jwt = jwt,
                jwtName = "Status List",
                checks = buildMap {
                    put(WebTokenCheck.TYP, "statuslist+jwt")
                    putAll(checks)
                },
                publicKey = null,
                certificateChainValidator = trustedRootCertificateChainValidator(trustedRootCert),
                atTime = atTime,
                maxValidity = maxValidity
            )
            return fromJwtBody(body, fetchedAt)
        }

        /**
         * Parses and validates JWT that holds the status list without validating its signature.
         *
         * @param jwt status list JWT representation
         * @param fetchedAt retrieval time used to compute TTL-based expiration when `ttl` is present
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [jwt] cannot be parsed as JWT status list
         */
        fun fromJwtNoTrust(
            jwt: String,
            fetchedAt: Instant = Clock.System.now(),
        ): CompressedStatusList {
            val parts = jwt.split('.')
            if (parts.size != 3) {
                throw InvalidRequestException("Status List: invalid")
            }
            val header = Json.parseToJsonElementBounded(
                parts[0].fromBase64Url().decodeToString()
            ).jsonObject
            JsonWebSignature.validateCriticalHeaders(header)
            val body = Json.parseToJsonElementBounded(
                parts[1].fromBase64Url().decodeToString()
            ).jsonObject
            return fromJwtBody(body, fetchedAt)
        }

        private fun fromJwtBody(
            body: JsonObject,
            fetchedAt: Instant = Clock.System.now(),
        ): CompressedStatusList {
            val exp = body["exp"]?.let { element ->
                try {
                    element.toNumericDateInstant("exp")
                } catch (e: IllegalStateException) {
                    throw IllegalArgumentException("Status List: ${e.message}", e)
                }
            }
            val ttlExpiration = body["ttl"]?.let { element ->
                val ttlSeconds = element.jsonPrimitive.longOrNull
                    ?: throw IllegalArgumentException("Status List: 'ttl' must be a number")
                require(ttlSeconds >= 0) { "Status List: 'ttl' must be non-negative" }
                fetchedAt + ttlSeconds.seconds
            }
            val expirationTime = resolveExpirationTime(exp, ttlExpiration, fetchedAt)
            return fromJson(
                json = body["status_list"]?.jsonObject
                    ?: throw IllegalArgumentException("missing required 'status_list' claim"),
                expirationTime = expirationTime
            )
        }

        /**
         * Parses JSON as status list.
         *
         * This method is mostly useful for testing, as JSON is typically wrapped in JWT.
         *
         * @param json JSON status list representation
         * @param expirationTime time when this status list expires
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [json] does not represent status list
         */
        fun fromJson(json: JsonObject, expirationTime: Instant): CompressedStatusList {
            val lst = json["lst"]
                ?: throw IllegalArgumentException("missing 'lst' in 'status_list' claim")
            val aggregationUri = json["aggregation_uri"]?.let { elem ->
                val prim = elem as? JsonPrimitive
                require(prim != null && prim.isString && prim.content.isNotBlank()) {
                    "Status List: 'aggregation_uri' must be a non-blank string"
                }
                prim.content
            }
            return CompressedStatusList(
                bitsPerItem = json["bits"]?.jsonPrimitive?.intOrNull
                    ?: throw IllegalArgumentException("missing 'bits' in 'status_list' claim"),
                compressedStatusList = lst.jsonPrimitive.content.fromBase64Url(),
                expirationTime = expirationTime,
                aggregationUri = aggregationUri,
            )
        }

        /**
         * Parses and validates CWT that holds the status list.
         *
         * @param cwt status list CWT representation
         * @param trustedRootCert root certificate to check CWT signature
         * @param checks additional checks for CWT validation
         * @param atTime time instant to check for expiration
         * @param maxValidity maximum CWT validity duration to accept
         * @param fetchedAt retrieval time used to compute TTL-based expiration when `ttl` is present
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [cwt] cannot be parsed as CWT status list
         * @throws InvalidRequestException when CWT validation fails
         */
        suspend fun fromCwt(
            cwt: ByteArray,
            trustedRootCert: X509Cert,
            checks: Map<WebTokenCheck, String> = mapOf(),
            atTime: Instant = Clock.System.now(),
            maxValidity: Duration = 365.days,
            fetchedAt: Instant = atTime,
        ): CompressedStatusList {
            val body = validateCwt(
                cwt = ByteString(cwt),
                cwtName = "Status List",
                checks = buildMap {
                    put(WebTokenCheck.TYP, "application/statuslist+cwt")
                    putAll(checks)
                },
                publicKey = null,
                certificateChainValidator = trustedRootCertificateChainValidator(trustedRootCert),
                atTime = atTime,
                maxValidity = maxValidity
            )
            return fromCborMap(body, fetchedAt)
        }

        /**
         * Parses and validates CWT that holds the status list without validating its signature.
         *
         * @param cwt status list CWT representation
         * @param fetchedAt retrieval time used to compute TTL-based expiration when `ttl` is present
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [cwt] cannot be parsed as CWT status list
         */
        fun fromCwtNoTrust(
            cwt: ByteArray,
            fetchedAt: Instant = Clock.System.now(),
        ): CompressedStatusList {
            val cbor = Cbor.decode(cwt.wrapAsByteStringUnsafe())
            val unwrapped = if (cbor is Tagged && cbor.tagNumber == Tagged.COSE_SIGN1) {
                cbor.taggedItem
            } else {
                cbor
            }
            val sign1 = unwrapped.asCoseSign1
            Cose.validateCriticalHeaders(sign1.protectedHeaders, sign1.unprotectedHeaders)

            val payload = sign1.payload
                ?: throw IllegalArgumentException("Status List: missing payload")
            val body = Cbor.decode(payload) as? CborMap
                ?: throw IllegalArgumentException("Status List: not a valid CWT")

            return fromCborMap(body, fetchedAt)
        }

        private fun fromCborMap(
            body: CborMap,
            fetchedAt: Instant = Clock.System.now(),
        ): CompressedStatusList {
            if (!body.hasKey(STATUS_LIST_CLAIM)) {
                throw IllegalArgumentException("not a valid status list CWT")
            }
            val exp = if (body.hasKey(WebTokenClaim.Exp.numKey!!)) {
                body[WebTokenClaim.Exp]
            } else {
                null
            }
            val ttlExpiration = if (body.hasKey(TTL_CLAIM)) {
                val ttlSeconds = body[TTL_CLAIM].asNumber
                require(ttlSeconds >= 0) { "Status List: 'ttl' must be non-negative" }
                fetchedAt + ttlSeconds.seconds
            } else {
                null
            }
            val expirationTime = resolveExpirationTime(exp, ttlExpiration, fetchedAt)
            return fromStatusListClaim(body[STATUS_LIST_CLAIM], expirationTime)
        }

        private fun resolveExpirationTime(
            exp: Instant?,
            ttlExpiration: Instant?,
            fetchedAt: Instant,
        ): Instant = when {
            exp != null && ttlExpiration != null -> minOf(exp, ttlExpiration)
            exp != null -> exp
            ttlExpiration != null -> ttlExpiration
            else -> fetchedAt + 20.minutes
        }

        /**
         * Parses CBOR as status list.
         *
         * This method is mostly useful for testing, as CBOR is typically wrapped in JWT.
         *
         * @param dataItem CBOR status list representation
         * @param expirationTime time when this status list expires
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [dataItem] does not represent status list
         */
        fun fromStatusListClaim(dataItem: DataItem, expirationTime: Instant): CompressedStatusList {
            val map = dataItem as? CborMap
                ?: throw IllegalArgumentException("invalid 'status_list' claim")
            val lst = map["lst"] as? Bstr
                ?: throw IllegalArgumentException("missing 'lst' in 'status_list' claim")
            val bits = map["bits"] as? Uint
                ?: throw IllegalArgumentException("missing 'bits' in 'status_list' claim")
            val aggregationUri = map.getOrNull("aggregation_uri")?.let { item ->
                val tstr = item as? Tstr
                    ?: throw IllegalArgumentException("Status List: 'aggregation_uri' must be a CBOR text string")
                require(tstr.value.isNotBlank()) {
                    "Status List: 'aggregation_uri' must not be blank"
                }
                tstr.value
            }
            return CompressedStatusList(
                bitsPerItem = bits.value.toInt(),
                compressedStatusList = lst.value,
                expirationTime = expirationTime,
                aggregationUri = aggregationUri,
            )
        }
    }
}