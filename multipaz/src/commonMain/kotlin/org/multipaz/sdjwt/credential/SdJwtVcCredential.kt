package org.multipaz.sdjwt.credential

import kotlin.concurrent.Volatile
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.claim.JsonClaim
import org.multipaz.credential.Credential
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.openid.claim.OpenID4VCIClaimDescription
import org.multipaz.openid.claim.findDisplayName
import org.multipaz.sdjwt.SdJwt
import org.multipaz.validation.ValidationFinding
import org.multipaz.validation.ValidationResult
import org.multipaz.validation.ValidationSeverity
import org.multipaz.validation.buildValidationResult
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * A SD-JWT VC credential, according to [draft-ietf-oauth-sd-jwt-vc-03]
 * (https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/).
 *
 * An object that implements this interface must also be a [Credential]
 */
interface SdJwtVcCredential {
    /**
     * The Verifiable Credential Type - or `vct` - as defined in section 3.2.2.1.1 of
     * [draft-ietf-oauth-sd-jwt-vc-03]
     * (https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/)
     */
    val vct: String

    /**
     * Other Verifiable Credential Types (VCTs) that can be used for matching in addition to [vct].
     *
     * For example, a national PID credential with [vct] set to `urn:eudi:pid:de:1` may extend the
     * base PID credential type `urn:eudi:pid:1` and include `urn:eudi:pid:1` in [otherVcts] so
     * that requests for `urn:eudi:pid:1` also match this credential.
     */
    val otherVcts: List<String>

    /**
     * The issuer-provided data associated with the credential, see [Credential.issuerProvidedData].
     *
     * This data must be the encoded string containing the SD-JWT VC. The SD-JWT VC itself is by
     * disclosures: `<header>.<body>.<signature>~<Disclosure 1>~<Disclosure 2>~...~<Disclosure N>~`
     */
    val issuerProvidedData: ByteString

    /**
     * The X.509 certificate chain for the issuer signature from the SD-JWT VC header (`x5c`), if present.
     *
     * @return the issuer [X509CertChain], or `null` if no `x5c` header is present.
     */
    suspend fun getIssuerCertChain(): X509CertChain? {
        val sdJwt = SdJwt.fromCompactSerialization(issuerProvidedData.decodeToString())
        return sdJwt.x5c
    }

    /**
     * Gets the top-level claims in the credential, see [Credential.getClaims].
     *
     * @param documentTypeRepository a [DocumentTypeRepository] or `null`.
     * @param locales BCP 47 language tags, most preferred first, used to pick display names from
     *   [org.multipaz.document.Document.openID4VCIClaimDescriptions]. If empty, the current platform
     *   locale is used.
     * @return a list of claims with values.
     * @throws IllegalStateException if the credential is not signed with an X.509-certified key.
     */
    suspend fun getClaimsImpl(
        documentTypeRepository: DocumentTypeRepository?,
        locales: List<String> = emptyList()
    ): List<JsonClaim> {
        val claimDescriptions = (this as? Credential)?.document?.openID4VCIClaimDescriptions ?: emptyList()
        val ret = mutableListOf<JsonClaim>()
        val sdJwt = SdJwt.fromCompactSerialization(issuerProvidedData.decodeToString())
        // We only support keys that are certified with the certificate chain. Web-based resolution
        // is not supported (and it is not clear it is suitable for identity credentials in general
        // if the future goal is to support (offline) proximity presentment).
        val x5c = sdJwt.x5c
            ?: throw IllegalStateException("Only X509-certified keys are supported in SD-JWT")
        val issuerLeafCert = x5c.certificates.firstOrNull()
            ?: throw IllegalStateException("SD-JWT 'x5c' certificate chain is empty")
        val issuerKey = issuerLeafCert.publicKey
        val processedJwt = sdJwt.verify(issuerKey)

        // By design, we only include the top-level claims.
        val dt = documentTypeRepository?.getDocumentTypeForJson(vct)
            ?: otherVcts.firstNotNullOfOrNull { documentTypeRepository?.getDocumentTypeForJson(it) }
            ?: (this as? Credential)?.document?.getDocumentType(locales)
        for ((claimName, claimValue) in processedJwt) {
            val attribute = dt?.jsonDocumentType?.claims?.get(claimName)
            val claimPath = buildJsonArray { add(claimName) }
            ret.add(
                JsonClaim(
                    displayName = dt?.jsonDocumentType?.claims?.get(claimName)?.displayName
                        ?: claimDescriptions.findDisplayName(claimPath, locales)
                        ?: claimName,
                    attribute = attribute,
                    vct = vct,
                    claimPath = claimPath,
                    value = claimValue
                )
            )
        }
        return ret
    }

    /**
     * Extracts validity from the credential
     *
     * @return a `Pair(validFrom, validUntil)`
     */
    suspend fun extractValidityFromIssuerDataImpl(): Pair<Instant, Instant> {
        val sdJwt = SdJwt.fromCompactSerialization(issuerProvidedData.decodeToString())
        // If SD-JWT somehow does not specify these values, treat it as effectively non-expiring
        val validFrom = sdJwt.validFrom ?: Instant.fromEpochMilliseconds(0)
        val validUntil = sdJwt.validUntil ?: Instant.fromEpochMilliseconds(Long.MAX_VALUE)
        return Pair(validFrom, validUntil)
    }

    /**
     * Validates candidate issuer-provided static authentication data against this SD-JWT VC
     * credential according to RFC 9901 and the SD-JWT VC profile.
     *
     * @param issuerProvidedAuthenticationData candidate issuer-provided static authentication data.
     * @param now reference time to check expiration and validity windows, or `null` to skip.
     * @return a [ValidationResult] containing any errors or warnings.
     */
    suspend fun validateSdJwtVc(
        issuerProvidedAuthenticationData: ByteString,
        now: Instant? = Clock.System.now()
    ): ValidationResult = buildValidationResult {
        val compactSerialization = try {
            issuerProvidedAuthenticationData.decodeToString()
        } catch (e: Throwable) {
            addError("Failed to decode issuerProvidedAuthenticationData as UTF-8: ${e.message}")
            return@buildValidationResult
        }

        val sdJwtValidation = SdJwt.validateVc(
            compactSerialization = compactSerialization,
            expectedVct = vct,
            now = now
        )
        addAll(sdJwtValidation)

        val sdJwt = try {
            SdJwt.fromCompactSerialization(compactSerialization)
        } catch (_: Throwable) {
            null
        }

        if (sdJwt != null) {
            val cred = this@SdJwtVcCredential as? Credential
            if (cred != null && cred.isCertified) {
                val expectedValidFrom = sdJwt.validFrom ?: Instant.fromEpochMilliseconds(0)
                if (cred.validFrom != expectedValidFrom) {
                    addError("Credential validFrom (${cred.validFrom}) does not match SD-JWT validFrom ($expectedValidFrom)")
                }
                val expectedValidUntil = sdJwt.validUntil ?: Instant.fromEpochMilliseconds(Long.MAX_VALUE)
                if (cred.validUntil != expectedValidUntil) {
                    addError("Credential validUntil (${cred.validUntil}) does not match SD-JWT validUntil ($expectedValidUntil)")
                }
            }

            if (this@SdJwtVcCredential is KeyBoundSdJwtVcCredential) {
                val kbCred = this@SdJwtVcCredential
                val kbKey = sdJwt.kbKey
                if (kbKey == null) {
                    addError("Key-bound credential is missing 'cnf.jwk' key-binding in SD-JWT")
                } else {
                    val keyInfo = try {
                        kbCred.secureArea.getKeyInfo(kbCred.alias)
                    } catch (e: Throwable) {
                        addError("Failed to get key info from SecureArea for alias '${kbCred.alias}': ${e.message}")
                        null
                    }
                    if (keyInfo != null && keyInfo.publicKey != kbKey) {
                        addError("Credential authentication key in SecureArea does not match 'cnf.jwk' in SD-JWT (presentations will fail)")
                    }
                }
            } else if (this@SdJwtVcCredential is KeylessSdJwtVcCredential) {
                if (sdJwt.kbKey != null) {
                    addWarning("Keyless credential contains unexpected key-binding 'cnf' claim in SD-JWT")
                }
            }
        }
    }
}

/**
 * Internal cache for verified SD-JWT VC payloads and resolved [JsonClaim] lists on certified credentials.
 */
internal class SdJwtVcClaimsCache {
    data class ClaimsCacheKey(
        val issuerData: ByteString,
        val documentType: DocumentType?,
        val locales: List<String>,
        val claimDescriptions: List<OpenID4VCIClaimDescription>,
    )

    @Volatile
    var verifiedPayload: Pair<ByteString, JsonObject>? = null

    @Volatile
    var cachedClaims: Pair<ClaimsCacheKey, List<JsonClaim>>? = null
}

internal suspend fun SdJwtVcCredential.getCachedClaimsImpl(
    cache: SdJwtVcClaimsCache,
    documentTypeRepository: DocumentTypeRepository?,
    locales: List<String> = emptyList(),
): List<JsonClaim> {
    val data = issuerProvidedData
    val credential = this as? Credential
    val claimDescriptions = credential?.document?.openID4VCIClaimDescriptions ?: emptyList()
    val dt = documentTypeRepository?.getDocumentTypeForJson(vct)
        ?: otherVcts.firstNotNullOfOrNull { documentTypeRepository?.getDocumentTypeForJson(it) }
        ?: credential?.document?.getDocumentType(locales)

    val cacheKey = SdJwtVcClaimsCache.ClaimsCacheKey(data, dt, locales, claimDescriptions)
    cache.cachedClaims?.let { (existingKey, existingClaims) ->
        if (existingKey == cacheKey) {
            return existingClaims
        }
    }

    val processedJwt = cache.verifiedPayload?.takeIf { it.first == data }?.second ?: run {
        val sdJwt = SdJwt.fromCompactSerialization(data.decodeToString())
        val x5c = sdJwt.x5c
            ?: throw IllegalStateException("Only X509-certified keys are supported in SD-JWT")
        val issuerLeafCert = x5c.certificates.firstOrNull()
            ?: throw IllegalStateException("SD-JWT 'x5c' certificate chain is empty")
        val issuerKey = issuerLeafCert.publicKey
        val verified = sdJwt.verify(issuerKey)
        if (credential == null || credential.isCertified) {
            cache.verifiedPayload = Pair(data, verified)
        }
        verified
    }

    val ret = ArrayList<JsonClaim>(processedJwt.size)
    for ((claimName, claimValue) in processedJwt) {
        val attribute = dt?.jsonDocumentType?.claims?.get(claimName)
        val claimPath = buildJsonArray { add(claimName) }
        ret.add(
            JsonClaim(
                displayName = attribute?.displayName
                    ?: claimDescriptions.findDisplayName(claimPath, locales)
                    ?: claimName,
                attribute = attribute,
                vct = vct,
                claimPath = claimPath,
                value = claimValue
            )
        )
    }
    if (credential == null || credential.isCertified) {
        cache.cachedClaims = Pair(cacheKey, ret)
    }
    return ret
}

internal val SD_JWT_VC_PROTOCOL_CLAIMS = setOf(
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "cnf",
    "vct",
    "vct#integrity",
    "status",
)

/**
 * Computes any claims revealed on the wire by filtering this SD-JWT VC to [requestedPaths] that
 * are not already covered by [requestedPaths] and are not clear protocol envelope claims.
 */
internal suspend fun SdJwtVcCredential.computeAdditionalDisclosedClaims(
    requestedPaths: List<JsonArray>,
    documentTypeRepository: DocumentTypeRepository?,
    locales: List<String> = emptyList(),
): List<JsonClaim> {
    val sdJwt = SdJwt.fromCompactSerialization(issuerProvidedData.decodeToString())
    val filterResult = sdJwt.filterWithRevealedClaims(requestedPaths)
    val credential = this as? Credential
    val claimDescriptions = credential?.document?.openID4VCIClaimDescriptions ?: emptyList()
    val dt = documentTypeRepository?.getDocumentTypeForJson(vct)
        ?: otherVcts.firstNotNullOfOrNull { documentTypeRepository?.getDocumentTypeForJson(it) }
        ?: credential?.document?.getDocumentType(locales)

    val additional = mutableListOf<JsonClaim>()
    for (revealed in filterResult.revealedClaims) {
        val topKey = (revealed.path.firstOrNull() as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (!revealed.fromDisclosure && topKey in SD_JWT_VC_PROTOCOL_CLAIMS) {
            continue
        }
        if (requestedPaths.any { SdJwt.requestedPathCovers(it, revealed.path) }) {
            continue
        }
        val attributeIdentifier = revealed.path
            .filter { it is JsonPrimitive && it.isString }
            .joinToString(".") { it.jsonPrimitive.content }
        val attribute = dt?.jsonDocumentType?.getDocumentAttribute(attributeIdentifier)
        val displayName = attribute?.displayName
            ?: claimDescriptions.findDisplayName(revealed.path, locales)
            ?: claimDescriptions.findDisplayName(revealed.path.withWildcardIndices(), locales)
            ?: revealed.path.joinToString(".") { it.jsonPrimitive.content }
        additional.add(
            JsonClaim(
                displayName = displayName,
                attribute = attribute,
                vct = vct,
                claimPath = revealed.path,
                value = revealed.value,
            )
        )
    }
    return additional
}

private fun JsonArray.withWildcardIndices(): JsonArray = JsonArray(
    map { element ->
        if (element is JsonPrimitive && !element.isString) {
            JsonNull
        } else {
            element
        }
    }
)

/**
 * Validates candidate issuer-provided static authentication data against this SD-JWT VC credential.
 *
 * @param issuerProvidedAuthenticationData candidate issuer-provided static authentication data.
 * @param now reference time for checking expiration and validity intervals, or `null` to skip.
 * @return a [ValidationResult] containing any errors or warnings.
 */
suspend fun SdJwtVcCredential.validate(
    issuerProvidedAuthenticationData: ByteString,
    now: Instant? = Clock.System.now()
): ValidationResult = (this as Credential).validate(issuerProvidedAuthenticationData, now)

/**
 * Validates this certified SD-JWT VC credential against its current issuer-provided data.
 *
 * @param now reference time for checking expiration and validity intervals, or `null` to skip.
 * @return a [ValidationResult] containing any errors or warnings.
 */
suspend fun SdJwtVcCredential.validate(
    now: Instant? = Clock.System.now()
): ValidationResult = (this as Credential).validate(now)