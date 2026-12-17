package org.multipaz.webtoken

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.OID
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.HybridSignature
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.RsaSignature
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.rpc.backend.Configuration
import org.multipaz.rpc.backend.getTable
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.storage.KeyExistsStorageException
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.webtoken.WebTokenClaim.Companion.get
import kotlin.collections.iterator
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * General-purpose JWT validation using a set of built-in required checks (critical header
 * parameters, expiration, not-before, issued-at, and signature validity) and a set of optional
 * checks specified in [checks] parameter.
 *
 * JWT signature is verified either using a supplied [publicKey] or using a
 * trusted key ([WebTokenCheck.TRUST] check must be specified in this case).
 *
 * Most of the optional checks just validate that a particular field in the JWT header or body
 * has certain value. Special optional checks are:
 *
 * [WebTokenCheck.IDENT] checks that `jti` value is fresh and was not used in any not-yet-unexpired JWT
 * that was validated before. The value that should be provided with this check id determines
 * JWT "jti namespace". Two identical `jti` values that belong to distinct namespaces are not
 * considered to be in conflict.
 *
 * [WebTokenCheck.TRUST] specifies that the signature must be checked against a known trusted key
 * (directly or through the certificate chain specified in `x5c`). The value provided with this
 * check id determines [Configuration] name that holds JSON-formatted object that maps
 * the name to the trusted key as either JWK or Base64-encode CA certificate. The name of the key
 * in the map is derived either from the X509 top certificate subject common name, from `kid`
 * parameter in JWT header or `iss` value in the JWT body.
 *
 * [WebTokenCheck.CHALLENGE] defines the nonce/challenge check using the value of the specified property.
 * The value given to this key in [checks] map is used as a property name in the body part of the
 * JWT. That property must exist. Its value is passed to [nonceValidator] function.
 *
 * @param jwt JWT to validate
 * @param jwtName name for the kind of JWT being validated, this is used to generate more meaningful
 *  exception messages
 * @param publicKey public key to use to check signature, either publicKey or [WebTokenCheck.TRUST]
 *  must be used.
 * @param checks validation checks to perform.
 * @param maxValidity when `exp` is not present determines expiration time based on `iat` claim;
 *  when `exp` claim is present, determines how far in the future it can be.
 * @param certificateChainValidator optional function to validate certificate chain in JWT; if
 *  the certificate chain is not valid it should throw [InvalidRequestException] exception,
 *  the returned value should indicate if the chain is trusted (in which case
 *  [WebTokenCheck.TRUST] check is not performed) or not ([WebTokenCheck.TRUST] still applies).
 * @param atTime time instant for expiration check.
 * @param nonceValidator function that must throw [ChallengeInvalidException] if nonce/challenge
 *  is not valid; this is used with [WebTokenCheck.CHALLENGE] check.
 * @return the validated JWT payload as a [JsonObject].
 * @throws ChallengeInvalidException when nonce or challenge check fails (see [WebTokenCheck.CHALLENGE])
 * @throws IllegalArgumentException with [SignatureVerificationException] as cause when signature
 *  verification fails
 * @throws InvalidRequestException when any other validation fails
 */
suspend fun validateJwt(
    jwt: String,
    jwtName: String,
    publicKey: PublicKey? = null,
    checks: Map<WebTokenCheck, String> = mapOf(),
    maxValidity: Duration = 10.hours,
    certificateChainValidator: (suspend (chain: X509CertChain, atTime: Instant) -> Boolean)? = null,
    atTime: Instant = Clock.System.now(),
    nonceValidator: suspend (nonce: String) -> Unit = Challenge::validateAndConsume
): JsonObject {
    require(publicKey == null || certificateChainValidator == null)
    val parts = jwt.split('.')
    if (parts.size != 3) {
        throw InvalidRequestException("$jwtName: invalid")
    }
    val header = Json.parseToJsonElementBounded(
        parts[0].fromBase64Url().decodeToString()
    ).jsonObject
    try {
        JsonWebSignature.validateCriticalHeaders(header)
    } catch (e: IllegalArgumentException) {
        throw InvalidRequestException("$jwtName: ${e.message}")
    }
    val body = Json.parseToJsonElementBounded(
        parts[1].fromBase64Url().decodeToString()
    ).jsonObject

    val algorithm = header["alg"]?.jsonPrimitive?.content?.let {
        Algorithm.fromJoseAlgorithmIdentifier(it)
    }

    val exp = body.getValidatedClaim(jwtName, WebTokenClaim.Exp)
    val nbf = body.getValidatedClaim(jwtName, WebTokenClaim.Nbf)
    val iat = body.getValidatedClaim(jwtName, WebTokenClaim.Iat)
    val expiration = validateWebTokenTimeClaims(
        tokenName = jwtName,
        exp = exp,
        nbf = nbf,
        iat = iat,
        maxValidity = maxValidity,
        atTime = atTime,
    )

    for ((check, expectedValue) in checks) {
        val claim = check.webTokenClaim
        if (claim != null) {
            val part = if (claim.header) header else body
            val fieldValue = part.getValidatedClaim(jwtName, claim)
            if (fieldValue != expectedValue) {
                throw InvalidRequestException("$jwtName: '${claim.strKey}' is incorrect or missing")
            }
        }
    }

    val certificateChain = header["x5c"]?.let { X509CertChain.fromX5c(it) }
    val caValidated = try {
        certificateChain != null &&
            (certificateChainValidator ?: ::basicCertificateChainValidator)
                .invoke(certificateChain, atTime)
    } catch (err: InvalidRequestException) {
        throw InvalidRequestException("$jwtName: ${err.message}")
    }

    val caName = checks[WebTokenCheck.TRUST]
    val key = if (caName == null) {
        if (publicKey == null && !caValidated) {
            throw InvalidRequestException("$jwtName: could not check signature, no public key found")
        }
        if (certificateChain == null || certificateChain.certificates.isEmpty()) {
            publicKey!!
        } else {
            if (publicKey != null) {
                certificateChain.certificates.last().verify(publicKey)
            }
            certificateChain.certificates.first().publicKey
        }
    } else {
        val issuer = body["iss"]?.jsonPrimitive?.content
        if (certificateChain != null) {
            val first = certificateChain.certificates.first()
            if (checks[WebTokenCheck.X5C_CN_ISS_MATCH] == "required") {
                if (issuer == null) {
                    throw InvalidRequestException("$jwtName: 'iss' must be specified")
                }
                val certificateSubject = first.subject.components[OID.COMMON_NAME.oid]?.value
                    ?: throw InvalidRequestException("$jwtName: no CN entry in 'x5c' certificate")
                if (issuer != certificateSubject) {
                    throw InvalidRequestException("$jwtName: 'iss' does not match 'x5c' certificate subject CN")
                }
            }
            if (!caValidated) {
                val topCertificate = certificateChain.certificates.last()
                val caKey = caPublicKey(
                    issuer = topCertificate.issuer.components[OID.COMMON_NAME.oid]?.value
                        ?: throw InvalidRequestException("$jwtName: No CN entry in 'x5c' CA"),
                    caName = caName
                )
                try {
                    topCertificate.verify(caKey)
                } catch (err: SignatureVerificationException) {
                    throw InvalidRequestException("$jwtName: signature check failed: ${err.message}")
                }
            }
            first.publicKey
        } else {
            val kid = header["kid"]?.jsonPrimitive?.content
                ?: throw InvalidRequestException(
                "$jwtName: either 'iss' and 'kid' or 'x5c' must be specified")
            if (issuer == null || issuer == kid) {
                // self-issued
                caPublicKey(kid, caName)
            } else {
                caPublicKey("$issuer#$kid", caName)
            }
        }
    }

    try {
        val message = jwt.take(jwt.length - parts[2].length - 1)
        val messageBytes = message.encodeToByteString()
        val signatureBytes = parts[2].fromBase64Url()
        when (key) {
            is EcPublicKey -> {
                val signature = EcSignature.fromCoseEncoded(signatureBytes)
                Crypto.checkSignature(
                    publicKey = key,
                    message = messageBytes,
                    algorithm = algorithm ?: key.curve.defaultSigningAlgorithmFullySpecified,
                    signature = signature
                )
            }
            is RsaPublicKey -> {
                Crypto.checkSignature(
                    publicKey = key,
                    message = messageBytes,
                    algorithm = algorithm ?: Algorithm.RS256,
                    signature = RsaSignature(signatureBytes)
                )
            }
            is MlDsaPublicKey -> {
                Crypto.checkSignature(
                    publicKey = key,
                    message = messageBytes,
                    algorithm = algorithm ?: key.algorithm,
                    signature = MlDsaSignature(signatureBytes)
                )
            }
            is HybridPublicKey -> {
                Crypto.checkSignature(
                    publicKey = key,
                    message = messageBytes,
                    algorithm = algorithm ?: key.algorithm,
                    signature = HybridSignature(signatureBytes)
                )
            }
            is MlKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with ML-KEM key")
            is HybridKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with hybrid KEM key")
        }
    } catch (e: SignatureVerificationException) {
        throw IllegalArgumentException("$jwtName: invalid JWT signature", e)
    }

    val nonceName = checks[WebTokenCheck.CHALLENGE]
    if (nonceName != null) {
        // must be given if WebTokenCheck.CHALLENGE is used
        val nonce = body[nonceName] ?: throw ChallengeInvalidException()
        if (nonce !is JsonPrimitive || !nonce.isString) {
            throw InvalidRequestException("$jwtName: '$nonceName' is invalid")
        }
        nonceValidator.invoke(nonce.content)
    }

    val jtiPartition = checks[WebTokenCheck.IDENT]
    if (jtiPartition != null) {
        val jti = body.getValidatedClaim(jwtName, WebTokenClaim.Jti) ?:
            throw InvalidRequestException("$jwtName: 'jti' is missing or invalid")
        try {
            BackendEnvironment.getTable(jtiTableSpec).insert(
                key = jti,
                data = buildByteString { },
                partitionId = jtiPartition,
                expiration = expiration
            )
        } catch (_: KeyExistsStorageException) {
            throw InvalidRequestException("$jwtName: given 'jti' value was used before")
        }
    }

    return body
}

private val keyCacheLock = Mutex()
private val keyCache = mutableMapOf<String, PublicKey>()
private var cachedConfiguration: Configuration? = null

internal suspend fun caPublicKey(
    issuer: String,
    caName: String
): PublicKey {
    val configuration = BackendEnvironment.getInterface(Configuration::class)
        ?: throw IllegalStateException("Configuration is required for WebTokenCheck.TRUST")
    val caPath = "$caName:$issuer"
    return keyCacheLock.withLock {
        if (cachedConfiguration != configuration) {
            keyCache.clear()
            cachedConfiguration = configuration
        }
        keyCache.getOrPut(caPath) {
            val ca = configuration.getValue(caName)?.let {
                Json.parseToJsonElementBounded(it).jsonObject[issuer]
            }
            when (ca) {
                is JsonPrimitive ->
                    X509Cert(ca.jsonPrimitive.content.fromBase64()).publicKey
                is JsonObject ->
                    PublicKey.fromJwk(ca)
                else -> {
                    throw InvalidRequestException("CA not registered: $caPath")
                }
            }
        }
    }
}

/**
 * Performs basic certificate chain validation using [X509CertChain.validate].
 *
 * @param certificateChain the [X509CertChain] to validate.
 * @param now the time instant at which to validate the certificate chain.
 * @return `false` (meaning this function cannot find the root certificate and establish trust)
 * @throws InvalidRequestException if the certificate chain is not valid
 */
suspend fun basicCertificateChainValidator(
    certificateChain: X509CertChain,
    now: Instant
): Boolean {
    try {
        certificateChain.validate(now)
    } catch (err: X509CertChainValidationException) {
        throw InvalidRequestException(err.message)
    }
    return false  // Certificate chain is valid, but no trust is established
}

/**
 * Creates certificate chain validator that checks if the given certificate chain can be validated
 * using given trusted root certificate.
 *
 * @param trustedRootCert trusted root certificate
 * @return validator which is appropriate for use with [validateJwt] and [validateCwt]
 *  functions as `certificateChainValidator` parameter
 */
fun trustedRootCertificateChainValidator(
    trustedRootCert: X509Cert
): suspend (certificateChain: X509CertChain, atTime: Instant) -> Boolean =
    { certificateChain, atTime ->
        val combinedChain = if (certificateChain.certificates.last() == trustedRootCert) {
            certificateChain
        } else {
            X509CertChain(certificateChain.certificates + trustedRootCert)
        }
        basicCertificateChainValidator(combinedChain, atTime)
        true  // valid and trusted
    }

private val jtiTableSpec = StorageTableSpec(
    name = "UsedJti",
    supportPartitions = true,
    supportExpiration = true
)

private val CLOCK_SKEW = 5.seconds

internal fun validateWebTokenTimeClaims(
    tokenName: String,
    exp: Instant?,
    nbf: Instant?,
    iat: Instant?,
    maxValidity: Duration,
    atTime: Instant,
): Instant {
    if (nbf != null && nbf > atTime + CLOCK_SKEW) {
        throw InvalidRequestException("$tokenName: token is not yet valid ('nbf' is in the future)")
    }
    if (iat != null && iat > atTime + CLOCK_SKEW) {
        throw InvalidRequestException("$tokenName: 'iat' is in the future")
    }
    if (nbf != null && exp != null && exp < nbf) {
        throw InvalidRequestException("$tokenName: 'exp' is before 'nbf'")
    }

    val expiration = exp ?: run {
        if (maxValidity == Duration.INFINITE) {
            atTime + 1.seconds
        } else {
            if (iat == null) {
                throw InvalidRequestException("$tokenName: either 'exp' or 'iat' is required")
            }
            if (iat > atTime) {
                atTime + maxValidity
            } else {
                iat + maxValidity
            }
        }
    }

    if (expiration < atTime) {
        throw InvalidRequestException("$tokenName: expired")
    }
    if (maxValidity != Duration.INFINITE && expiration > atTime + maxValidity) {
        throw InvalidRequestException("$tokenName: expiration is too far in the future")
    }
    return expiration
}

private fun <T : Any> JsonObject.getValidatedClaim(tokenName: String, claim: WebTokenClaim<T>): T? =
    try {
        this[claim]
    } catch (e: IllegalArgumentException) {
        throw InvalidRequestException("$tokenName: invalid '${claim.strKey}' claim: ${e.message}")
    }

/** Log tag used by [validateJwt]. */
const val TAG = "validateJwt"