package org.multipaz.revocation

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X509Cert
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.toNumericDateInstant
import org.multipaz.util.wrapAsByteStringUnsafe
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.webtoken.WebTokenClaim
import org.multipaz.webtoken.WebTokenClaim.Companion.put
import org.multipaz.webtoken.buildCwt
import org.multipaz.webtoken.trustedRootCertificateChainValidator
import org.multipaz.webtoken.validateCwt
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Revocation list as defined in ISO/IEC 18013-5 Section 11.3.6.4 "Identifier list details"
 *
 * Documents with identifiers in the [identifiers] set are considered invalid/revoked. Document
 * identifier for the purposes of revocation is stored [RevocationStatus.IdentifierList.id] in
 * [org.multipaz.mdoc.mso.MobileSecurityObject.revocationStatus].
 *
 * @property aggregationUri optional URI of a revocation list aggregation endpoint (`aggregation_uri`).
 * @param [identifiers] set of identifiers of revoked document
 * @param [creationTime] time when this object was created
 * @param [expirationTime] time when this object expires and should be refreshed
 * @param [aggregationUri] optional URI of a revocation list aggregation endpoint (`aggregation_uri`)
 */
@CborSerializable(typeId = "identifierList")
class IdentifierList(
    internal val identifiers: Set<ByteString>,
    override val creationTime: Instant = Clock.System.now(),
    override val expirationTime: Instant = creationTime + 20.minutes,
    override val aggregationUri: String? = null,
): RevocationData() {
    init {
        require(aggregationUri == null || aggregationUri.isNotBlank()) {
            "Identifier List: 'aggregation_uri' must not be blank"
        }
    }
    /**
     * Serializes this list as CWT.
     *
     * @param key key for CWT signing
     * @param subject CWT subject field (typically URL which is used to serve this identifier list)
     * @return serialized CWT
     */
    suspend fun serializeAsCwt(
        key: AsymmetricKey,
        subject: String,
    ): ByteArray = buildCwt(
        key = key,
        type = "application/identifierlist+cwt",
        creationTime = creationTime,
        expiresIn = expirationTime - creationTime
    ) {
        put(WebTokenClaim.Sub, subject)
        putCborMap(IDENTIFIER_LIST_CLAIM) {
            putCborMap("identifiers") {
                identifiers.forEach { identifier ->
                    putCborMap(identifier.toDataItem()) {}
                }
            }
            aggregationUri?.let { put("aggregation_uri", it) }
        }
        put(TTL_CLAIM, (expirationTime - creationTime).inWholeSeconds)
    }.toByteArray()

    /**
     * Checks if this identifier list contains the given identifier
     *
     * @param identifier identifier to check
     * @return if this list contains the given identifier
     */
    fun contains(identifier: ByteString) = identifiers.contains(identifier)

    /**
     * Checks if this identifier list contains the given identifier
     *
     * @param identifier identifier to check
     * @return if this list contains the given identifier
     */
    fun contains(identifier: Bstr) = identifiers.contains(identifier.value)

    /**
     * Builder class for [IdentifierList].
     */
    class Builder {
        private val identifiers = mutableSetOf<ByteString>()
        private var aggregationUri: String? = null

        /**
         * Adds an identifier to the list.
         *
         * @param identifier identifier to add
         */
        fun add(identifier: ByteString) {
            identifiers.add(identifier)
        }

        /**
         * Sets the optional aggregation URI for this identifier list.
         *
         * @param aggregationUri the `aggregation_uri` value or `null`.
         * @return the builder.
         */
        fun setAggregationUri(aggregationUri: String?): Builder {
            this.aggregationUri = aggregationUri
            return this
        }

        /**
         * Builds [IdentifierList] object.
         */
        fun build(): IdentifierList {
            return IdentifierList(
                identifiers = identifiers.toSet(),
                aggregationUri = aggregationUri,
            )
        }
    }

    companion object {
        private const val EXP_CLAIM = 4L
        private const val IAT_CLAIM = 6L
        private const val IDENTIFIER_LIST_CLAIM = 65530L
        private const val TTL_CLAIM = 65534L

        /**
         * Parses and validates CWT that holds the identifier list.
         *
         * @param cwt identifier list CWT representation
         * @param trustedRootCert root certificate to check CWT signature
         * @param checks additional checks for JWT validation
         * @param atTime time instant to check for expiration
         * @param maxValidity maximum CWT validity duration to accept
         * @param fetchedAt retrieval time used to compute TTL-based expiration when `ttl` is present
         * @return parsed [IdentifierList]
         * @throws IllegalArgumentException when [cwt] cannot be parsed as CWT identifier list
         * @throws InvalidRequestException when CWT validation fails
         */
        suspend fun fromCwt(
            cwt: ByteArray,
            trustedRootCert: X509Cert,
            checks: Map<WebTokenCheck, String> = mapOf(),
            atTime: Instant = Clock.System.now(),
            maxValidity: Duration = 365.days,
            fetchedAt: Instant = atTime,
        ): IdentifierList {
            val body = validateCwt(
                cwt = ByteString(cwt),
                cwtName = "Identifier List",
                checks = buildMap {
                    put(WebTokenCheck.TYP, "application/identifierlist+cwt")
                    putAll(checks)
                },
                publicKey = null,
                certificateChainValidator = trustedRootCertificateChainValidator(trustedRootCert),
                atTime = atTime,
                maxValidity = maxValidity
            )
            return fromCwtBody(body, fetchedAt)
        }

        /**
         * Parses and validates CWT that holds the identifier list without validating its signature.
         *
         * @param cwt identifier list CWT representation
         * @param fetchedAt retrieval time used to compute TTL-based expiration when `ttl` is present
         * @return parsed [IdentifierList]
         * @throws IllegalArgumentException when [cwt] cannot be parsed as CWT identifier list
         */
        fun fromCwtNoTrust(
            cwt: ByteArray,
            fetchedAt: Instant = Clock.System.now(),
        ): IdentifierList {
            val cbor = Cbor.decode(cwt.wrapAsByteStringUnsafe())
            val unwrapped = if (cbor is Tagged && cbor.tagNumber == Tagged.COSE_SIGN1) {
                cbor.taggedItem
            } else {
                cbor
            }
            val sign1 = unwrapped.asCoseSign1
            Cose.validateCriticalHeaders(sign1.protectedHeaders, sign1.unprotectedHeaders)

            val payload = sign1.payload
                ?: throw IllegalArgumentException("Identifier List: missing payload")
            val body = Cbor.decode(payload) as? CborMap
                ?: throw IllegalArgumentException("Identifier List: not a valid CWT")

            return fromCwtBody(body, fetchedAt)
        }

        private fun fromCwtBody(
            body: CborMap,
            fetchedAt: Instant = Clock.System.now(),
        ): IdentifierList {
            if (!body.hasKey(IDENTIFIER_LIST_CLAIM)) {
                throw IllegalArgumentException("not a valid identifier list CWT")
            }
            val identifierListClaim = body[IDENTIFIER_LIST_CLAIM] as? CborMap
                ?: throw IllegalArgumentException("not a valid identifier list CWT")
            if (!identifierListClaim.hasKey("identifiers")) {
                throw IllegalArgumentException("not a valid identifier list CWT")
            }
            val identifiers = identifierListClaim["identifiers"] as? CborMap
                ?: throw IllegalArgumentException("not a valid identifier list CWT")
            val issuedAt = body.getOrNull(IAT_CLAIM)?.toNumericDateInstant("iat")
            val creationTime = issuedAt ?: fetchedAt
            val exp = body.getOrNull(EXP_CLAIM)?.toNumericDateInstant("exp")
            val ttlExpiration = body.getOrNull(TTL_CLAIM)?.let { ttl ->
                val ttlSeconds = ttl.asNumber
                require(ttlSeconds >= 0) { "Identifier List: 'ttl' must be non-negative" }
                fetchedAt + ttlSeconds.seconds
            }
            val expirationTime = when {
                exp != null && ttlExpiration != null -> minOf(exp, ttlExpiration)
                exp != null -> exp
                ttlExpiration != null -> ttlExpiration
                else -> fetchedAt + 20.minutes
            }
            val aggregationUri = identifierListClaim.getOrNull("aggregation_uri")?.let { item ->
                val tstr = item as? Tstr
                    ?: throw IllegalArgumentException("Identifier List: 'aggregation_uri' must be a CBOR text string")
                require(tstr.value.isNotBlank()) {
                    "Identifier List: 'aggregation_uri' must not be blank"
                }
                tstr.value
            }
            val parsedIdentifiers = buildSet {
                for (identifier in identifiers.items.keys) {
                    if (identifier is Bstr) {
                        add(identifier.value)
                    }
                }
            }
            return IdentifierList(
                identifiers = parsedIdentifiers,
                creationTime = creationTime,
                expirationTime = expirationTime,
                aggregationUri = aggregationUri,
            )
        }
    }
}