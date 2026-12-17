package org.multipaz.sdjwt

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.revocation.RevocationStatus
import org.multipaz.validation.ValidationResult
import org.multipaz.validation.ValidationResultBuilder
import org.multipaz.validation.buildValidationResult
import org.multipaz.sdjwt.DisclosureMetadata.Companion.isClaimSelectivelyDisclosable
import org.multipaz.sdjwt.DisclosureMetadata.Companion.isIndexSelectivelyDisclosable
import org.multipaz.sdjwt.DisclosureMetadata.Companion.toDisclosureMetadata
import org.multipaz.sdjwt.DisclosureUtil.putClaimDisclosureDigests
import org.multipaz.sdjwt.DisclosureUtil.toArrayDigestElement
import org.multipaz.sdjwt.DisclosureUtil.toArrayDisclosure
import org.multipaz.sdjwt.DisclosureUtil.toClaimDisclosure
import org.multipaz.webtoken.buildJwt
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.checkJsonNestingDepth
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toBase64UrlBytes
import org.multipaz.util.toNumericDateInstant
import kotlin.collections.iterator
import kotlin.random.Random
import kotlin.time.Duration

private const val TAG = "SdJwt"

/**
 * A concrete claim value revealed by an [SdJwt] after processing its disclosures.
 *
 * @property path the JSON path components to the revealed claim (strings for object keys and
 *   non-negative integer [JsonPrimitive]s for pre-redaction array indices).
 * @property value the concrete revealed leaf [JsonElement] (a [JsonPrimitive], an empty
 *   [JsonObject], or an empty [JsonArray]).
 * @property fromDisclosure `true` if this claim was revealed directly by a disclosure or as a plain
 *   member/element nested inside a kept disclosure; `false` if it sits in the clear in the
 *   issuer-signed JWT payload.
 */
data class SdJwtRevealedClaim(
    val path: JsonArray,
    val value: JsonElement,
    val fromDisclosure: Boolean,
)

/**
 * The result of filtering an [SdJwt] together with the full list of claims actually revealed.
 *
 * @property sdJwt the filtered [SdJwt].
 * @property revealedClaims every concrete claim revealed by [sdJwt], including any sibling members
 *   or elements inside kept parent disclosures.
 */
data class SdJwtFilterResult(
    val sdJwt: SdJwt,
    val revealedClaims: List<SdJwtRevealedClaim>,
)

/**
 * A SD-JWT according to [RFC 9901](https://datatracker.ietf.org/doc/rfc9901/).
 *
 * When a [SdJwt] instance is initialized, cursory checks on the provided string with the compact serialization are
 * performed. Full verification of the SD-JWT can be performed using the [verify] method which also returns
 * the processed payload.
 *
 * For presentment, first use one of the [filter] methods to generate an SD-JWT with a reduced set of disclosures. If
 * the SD-JWT is not using key-binding (can be checked by see if [kbKey] is `null`), the resulting SD-JWT can be sent
 * to the verifier. Otherwise use one of the [present] methods to generate a [SdJwtKb] instance. This implementation
 * supports SD-JWTs with disclosures nested at any level.
 *
 * To create a SD-JWT, use [Companion.fromCompactSerialization] or [Companion.create]. This currently only supports
 * creating SD-JWT with fully recursive disclosures.
 *
 * This class is immutable.
 *
 * @property compactSerialization the compact serialization of the SD-JWT.
 * @property digestAlg the digest algorithm used.
 * @property jwtBody The body of the issuer-signed JWT.
 * @throws IllegalArgumentException if the given compact serialization is malformed.
 */
class SdJwt private constructor(
    val compactSerialization: String,
    val digestAlg: Algorithm,
    val jwtBody: JsonObject,
    private val header: String,
    private val body: String,
    private val signature: String,
    private val hashToDisclosureString: Map<String, String>
) {
    /** The header of the issuer-signed JWT. */
    val jwtHeader: JsonObject by lazy {
        Json.decodeFromStringBounded(JsonObject.serializer(), header.fromBase64Url().decodeToString())
    }

    /**
     * The certificate chain in the `x5c` header element of the issuer-signed JWT, if present.
     */
    val x5c: X509CertChain? by lazy {
        jwtHeader["x5c"]?.let { X509CertChain.fromX5c(it) }
    }

    /** The value of the `iss` or `issuer` claim in the issuer-signed JWT, if present. */
    val issuer: String? by lazy {
        (jwtBody["iss"] ?: jwtBody["issuer"])?.jsonPrimitive?.content
    }

    /** The value of the `sub` claim in the issuer-signed JWT, if present. */
    val subject: String? by lazy {
        jwtBody["sub"]?.jsonPrimitive?.content
    }

    /** The value of the `vct` claim in the issuer-signed JWT, if present. */
    val credentialType: String? by lazy {
        jwtBody["vct"]?.jsonPrimitive?.content
    }

    /** The value of the `iat` claim in the issuer-signed JWT, if present. */
    val issuedAt: Instant? by lazy {
        jwtBody["iat"]?.toNumericDateInstant("iat")
    }

    /** The value of the `nbf` claim in the issuer-signed JWT, if present. */
    val validFrom: Instant? by lazy {
        jwtBody["nbf"]?.toNumericDateInstant("nbf")
    }

    /** The value of the `exp` claim in the issuer-signed JWT, if present. */
    val validUntil: Instant? by lazy {
        jwtBody["exp"]?.toNumericDateInstant("exp")
    }

    /** The value of the `cnf` claim in the issuer-signed JWT, if present. */
    val kbKey: PublicKey? by lazy {
        jwtBody["cnf"]?.jsonObject["jwk"]?.jsonObject?.let { PublicKey.fromJwk(it) }
    }

    /** The parsed `status` claim in the issuer-signed JWT, if present. */
    val revocationStatus: RevocationStatus? by lazy {
        jwtBody["status"]?.let { RevocationStatus.fromJson(it) }
    }

    /** The compact serialization of the issuer-signed JWT without disclosures. */
    internal val issuerJwt: String
        get() = "$header.$body.$signature"

    /** Returns the raw disclosure string for [digest], if present. */
    internal fun disclosureStringForDigest(digest: String): String? = hashToDisclosureString[digest]

    /**
     * The disclosures in the SD-JWT.
     *
     * Each string is a base64url-encoded of the JSON array as described in section 1.2
     * of the SD-JWT specification.
     */
    val disclosures: List<String> by lazy {
        hashToDisclosureString.values.toList()
    }

    /**
     * Verifies a SD-JWT according to Section 7.1 of the SD-JWT specification.
     *
     * @param issuerKey the issuer's key to use for verification.
     * @return the processed SD-JWT payload.
     * @throws IllegalArgumentException if the SD-JWT structure, critical header parameters, or disclosures are
     *   invalid, or if the maximum nesting depth or traversal limit is exceeded.
     * @throws SignatureVerificationException if the issuer signature failed to validate.
     */
    suspend fun verify(
        issuerKey: PublicKey,
    ): JsonObject {
        // TODO: make sure we perform all checks in Section 7.1
        try {
            JsonWebSignature.verify("$header.$body.$signature", issuerKey)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw SignatureVerificationException("Error validating issuer signature", e)
        }
        return resolveProcessedClaims()
    }

    /**
     * Resolves the selectively disclosed claims in this [SdJwt] **without** verifying the issuer's
     * cryptographic signature.
     *
     * Callers must not treat the returned payload as authentic or trusted. Prefer [verify]
     * whenever an issuer public key is available.
     *
     * @return the processed SD-JWT payload with disclosures resolved.
     * @throws IllegalArgumentException if the SD-JWT structure, critical header parameters, or
     *   disclosures are invalid, or if the maximum nesting depth or traversal limit is exceeded.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun parseUnverifiedClaims(): JsonObject {
        JsonWebSignature.validateCriticalHeaders(jwtHeader)
        return resolveProcessedClaims()
    }

    private fun resolveProcessedClaims(): JsonObject {
        val referencedDisclosureStrings = mutableSetOf<String>()
        val seenDigests = mutableSetOf<String>()
        val visitedNodes = intArrayOf(0)
        val processedPayload = processObject(
            obj = jwtBody,
            hashToDisclosureString = hashToDisclosureString,
            path = mutableListOf(),
            depth = 1,
            seenDigests = seenDigests,
            visitedNodes = visitedNodes,
            visitor = { _, _, disclosure, _ ->
                if (disclosure != null && !referencedDisclosureStrings.add(disclosure)) {
                    throw IllegalArgumentException("Disclosure referenced more than once")
                }
            }
        )
        if (referencedDisclosureStrings.size != hashToDisclosureString.size) {
            throw IllegalArgumentException(
                "SD-JWT contains unreferenced disclosures (referenced ${referencedDisclosureStrings.size} of ${hashToDisclosureString.size})"
            )
        }
        return processedPayload
    }

    /**
     * Validates this [SdJwt] according to RFC 9901.
     *
     * @param now reference time to check expiration and validity windows, or `null` to skip.
     * @return a [ValidationResult] containing any errors or warnings.
     */
    suspend fun validate(now: Instant? = Clock.System.now()): ValidationResult = buildValidationResult {
        // 1. Header validation
        val typ = jwtHeader["typ"]?.jsonPrimitive?.content
        val recognizedTypes = listOf(
            "sd-jwt",
            "application/sd-jwt",
            "dc+sd-jwt",
            "vc+sd-jwt",
            "application/dc+sd-jwt",
            "application/vc+sd-jwt"
        )
        if (typ == null) {
            addWarning("SD-JWT header is missing 'typ' parameter")
        } else if (typ !in recognizedTypes) {
            addWarning("SD-JWT header has unrecognized 'typ': '$typ'")
        }

        val algStr = jwtHeader["alg"]?.jsonPrimitive?.content
        if (algStr == null) {
            addError("SD-JWT header is missing 'alg' parameter")
        } else {
            val alg = try {
                Algorithm.fromJoseAlgorithmIdentifier(algStr)
            } catch (_: Throwable) {
                null
            }
            if (alg == null) {
                addError("Unsupported signing algorithm in SD-JWT header: '$algStr'")
            }
        }

        try {
            JsonWebSignature.validateCriticalHeaders(jwtHeader)
        } catch (e: IllegalArgumentException) {
            addError("SD-JWT header has invalid or unsupported 'crit' parameter: ${e.message}")
        }

        val certChain = x5c
        if (certChain == null) {
            addError("SD-JWT header does not contain 'x5c' certificate chain")
        } else {
            if (certChain.certificates.isEmpty()) {
                addError("SD-JWT 'x5c' certificate chain is empty")
            } else {
                val leafCert = certChain.certificates.first()
                try {
                    if (leafCert.keyUsage.isNotEmpty()) {
                        if (!leafCert.keyUsage.contains(X509KeyUsage.DIGITAL_SIGNATURE)) {
                            addError("Issuer certificate in 'x5c' does not have DIGITAL_SIGNATURE key usage")
                        }
                        if (leafCert.keyUsage.contains(X509KeyUsage.KEY_CERT_SIGN)) {
                            addWarning("Issuer certificate in 'x5c' has KEY_CERT_SIGN key usage (issuer certificate should not be a CA)")
                        }
                    }
                    if (leafCert.basicConstraints?.first == true) {
                        addWarning("Issuer certificate in 'x5c' has Basic Constraints CA=true (issuer certificate should not be a CA)")
                    }
                    if (now != null) {
                        if (now < leafCert.validityNotBefore) {
                            addWarning("Issuer certificate is not yet valid (notBefore: ${leafCert.validityNotBefore}, current time: $now)")
                        }
                        if (now > leafCert.validityNotAfter) {
                            addWarning("Issuer certificate is expired (notAfter: ${leafCert.validityNotAfter}, current time: $now)")
                        }
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    addError("Failed to parse issuer certificate in 'x5c': ${e.message}")
                }
                try {
                    JsonWebSignature.verify("$header.$body.$signature", leafCert.publicKey)
                } catch (e: SignatureVerificationException) {
                    addError("SD-JWT issuer signature verification failed: ${e.message}")
                } catch (e: Throwable) {
                    if (e is CancellationException) throw e
                    addError("Error verifying SD-JWT issuer signature: ${e.message}")
                }
            }
        }

        // 2. Payload validation
        val sdAlgStr = jwtBody["_sd_alg"]?.jsonPrimitive?.content
        if (sdAlgStr != null) {
            val supported = listOf("sha-256", "sha-384", "sha-512")
            if (sdAlgStr.lowercase() !in supported) {
                addError("Unsupported digest algorithm in '_sd_alg': '$sdAlgStr'")
            }
        }

        val iss = issuer
        if (iss.isNullOrEmpty()) {
            addError("SD-JWT missing 'iss' claim")
        }

        if (validFrom != null && validUntil != null && validUntil!! <= validFrom!!) {
            addError("SD-JWT 'exp' ($validUntil) must be later than 'nbf' ($validFrom)")
        }
        if (issuedAt != null && validUntil != null && validUntil!! <= issuedAt!!) {
            addError("SD-JWT 'exp' ($validUntil) must be later than 'iat' ($issuedAt)")
        }
        if (issuedAt != null && validFrom != null && validFrom!! < issuedAt!!) {
            addWarning("SD-JWT 'nbf' ($validFrom) is earlier than 'iat' ($issuedAt)")
        }
        if (now != null) {
            if (validFrom != null && now < validFrom!!) {
                addWarning("SD-JWT is not yet valid ('nbf': $validFrom, current time: $now)")
            }
            if (validUntil != null && now > validUntil!!) {
                addError("SD-JWT is expired ('exp': $validUntil, current time: $now)")
            }
        }
        if (certChain != null && certChain.certificates.isNotEmpty()) {
            val leafCert = certChain.certificates.first()
            val referenceTimestamp = issuedAt ?: validFrom
            if (referenceTimestamp != null) {
                if (referenceTimestamp < leafCert.validityNotBefore) {
                    addError("SD-JWT issuance/validity ($referenceTimestamp) is before issuer certificate validity period (notBefore: ${leafCert.validityNotBefore})")
                }
                if (referenceTimestamp > leafCert.validityNotAfter) {
                    addError("SD-JWT issuance/validity ($referenceTimestamp) is after issuer certificate validity period (notAfter: ${leafCert.validityNotAfter})")
                }
            }
            if (validUntil != null && validUntil!! > leafCert.validityNotAfter) {
                addWarning("SD-JWT 'exp' ($validUntil) is after issuer certificate validity period (notAfter: ${leafCert.validityNotAfter})")
            }
        }

        if (jwtBody.containsKey("cnf")) {
            val cnfObj = jwtBody["cnf"]
            if (cnfObj !is JsonObject) {
                addError("SD-JWT 'cnf' claim is not a JSON object")
            } else if (!cnfObj.containsKey("jwk")) {
                addWarning("SD-JWT 'cnf' claim does not contain 'jwk'")
            } else {
                try {
                    kbKey
                } catch (e: Throwable) {
                    addError("Failed to parse public key from 'cnf.jwk': ${e.message}")
                }
            }
        }

        // 3. Disclosures and tree validation
        val parsedDisclosures = mutableMapOf<String, Disclosure>()
        val seenHashes = mutableSetOf<String>()
        for (discStr in disclosures) {
            val disc = try {
                Disclosure.fromDisclosureString(discStr)
            } catch (e: Throwable) {
                addError("Failed to parse disclosure: ${e.message}")
                null
            }
            if (disc != null) {
                addAll(disc.validate())
                val hash = disc.calculateDigest(digestAlg)
                if (!seenHashes.add(hash)) {
                    addWarning("Duplicate disclosure with digest '$hash' in SD-JWT")
                }
                parsedDisclosures[hash] = disc
            }
        }

        val referencedDigests = mutableSetOf<String>()
        val visitedDigests = mutableSetOf<String>()
        val depthExceeded = booleanArrayOf(false)
        val visitedNodes = intArrayOf(0)
        val nodeBudgetExceeded = booleanArrayOf(false)
        validateDigestTree(
            builder = this,
            obj = jwtBody,
            referencedDigests = referencedDigests,
            visitedDigests = visitedDigests,
            hashToDisclosure = parsedDisclosures,
            depth = 1,
            depthExceeded = depthExceeded,
            visitedNodes = visitedNodes,
            nodeBudgetExceeded = nodeBudgetExceeded,
        )

        for (refDigest in referencedDigests) {
            if (!hashToDisclosureString.containsKey(refDigest)) {
                addError("Digest '$refDigest' referenced in claims tree is missing from SD-JWT disclosures")
            }
        }

        for ((hash, disc) in parsedDisclosures) {
            if (hash !in referencedDigests) {
                val label = disc.claimName ?: "<array-element>"
                addError("Orphaned disclosure '$label' (digest $hash) is not referenced in the SD-JWT claims tree")
            }
        }
    }

    /**
     * Validates this [SdJwt] according to the SD-JWT VC specification.
     *
     * This runs all RFC 9901 checks via [validate] and additionally enforces SD-JWT VC profile requirements:
     * - The header 'typ' must be a recognized VC type ('vc+sd-jwt', 'dc+sd-jwt', or mime-type equivalent).
     * - The 'vct' claim must be present (and match [expectedVct] if provided).
     * - Top-level disclosures must not selectively disclose 'vct', 'vct#integrity', or 'status'.
     * - The 'status' claim (if present) must be a valid status list claim.
     *
     * @param expectedVct the expected Verifiable Credential Type, or `null` to only check that 'vct' is present.
     * @param now reference time to check expiration and validity windows, or `null` to skip.
     * @return a [ValidationResult] containing any errors or warnings.
     */
    suspend fun validateVc(
        expectedVct: String? = null,
        now: Instant? = Clock.System.now()
    ): ValidationResult = buildValidationResult {
        addAll(validate(now))

        val typ = jwtHeader["typ"]?.jsonPrimitive?.content
        val vcTypes = listOf("dc+sd-jwt", "vc+sd-jwt", "application/dc+sd-jwt", "application/vc+sd-jwt")
        if (typ == null) {
            addError("SD-JWT VC header is missing 'typ' parameter (expected 'vc+sd-jwt' or 'dc+sd-jwt')")
        } else if (typ !in vcTypes) {
            addError("SD-JWT VC header 'typ' must be one of ${vcTypes.joinToString(", ")} (found '$typ')")
        }

        val vctClaim = credentialType
        if (vctClaim.isNullOrEmpty()) {
            addError("SD-JWT VC missing 'vct' claim")
        } else if (expectedVct != null && vctClaim != expectedVct) {
            addError("SD-JWT VC 'vct' claim '$vctClaim' does not match expected '$expectedVct'")
        }

        val topLevelSd = jwtBody["_sd"] as? JsonArray
        if (topLevelSd != null) {
            for (digestElem in topLevelSd) {
                val digest = (digestElem as? JsonPrimitive)?.takeIf { it.isString }?.content ?: continue
                val discStr = hashToDisclosureString[digest] ?: continue
                val disc = try {
                    Disclosure.fromDisclosureString(discStr)
                } catch (_: IllegalArgumentException) {
                    null
                } catch (_: SerializationException) {
                    null
                }
                if (disc != null && !disc.isArrayElement &&
                    disc.claimName in setOf("vct", "vct#integrity", "status")
                ) {
                    addError("Claim '${disc.claimName}' cannot be selectively disclosed in an SD-JWT VC")
                }
            }
        }

        if (jwtBody.containsKey("status")) {
            val statusObj = jwtBody["status"]
            if (statusObj !is JsonObject) {
                addError("SD-JWT VC 'status' claim is not a JSON object")
            } else {
                if (statusObj.containsSelectiveDisclosure()) {
                    addError("Claim 'status' cannot contain selectively disclosable claims in an SD-JWT VC")
                }
                try {
                    revocationStatus
                } catch (e: Throwable) {
                    addError("Failed to parse 'status' claim: ${e.message}")
                }
            }
        }
    }

    private fun validateDigestTree(
        builder: ValidationResultBuilder,
        obj: JsonObject,
        referencedDigests: MutableSet<String>,
        visitedDigests: MutableSet<String>,
        hashToDisclosure: Map<String, Disclosure>,
        depth: Int = 1,
        depthExceeded: BooleanArray = booleanArrayOf(false),
        visitedNodes: IntArray = intArrayOf(0),
        nodeBudgetExceeded: BooleanArray = booleanArrayOf(false),
    ) {
        if (++visitedNodes[0] > MAX_TRAVERSAL_NODES) {
            if (!nodeBudgetExceeded[0]) {
                nodeBudgetExceeded[0] = true
                builder.addError("Maximum SD-JWT traversal node count ($MAX_TRAVERSAL_NODES) exceeded")
            }
            return
        }
        if (depth > DEFAULT_MAX_JSON_DEPTH) {
            if (!depthExceeded[0]) {
                depthExceeded[0] = true
                builder.addError("Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded")
            }
            return
        }
        val directSd = obj["_sd"]
        val directDigests = mutableListOf<String>()
        if (directSd is JsonArray) {
            for (digestElem in directSd) {
                if (digestElem is JsonPrimitive && digestElem.isString) {
                    val digest = digestElem.content
                    directDigests.add(digest)
                    referencedDigests.add(digest)
                } else {
                    builder.addError("Element in '_sd' array is not a string primitive: $digestElem")
                }
            }
        }

        for (digest in directDigests) {
            if (!visitedDigests.add(digest)) {
                builder.addError("Circular disclosure reference detected for digest '$digest'")
                continue
            }
            val disclosure = hashToDisclosure[digest]
            if (disclosure != null) {
                if (disclosure.isArrayElement) {
                    builder.addError("Array element disclosure (digest $digest) is referenced in an object '_sd' array")
                } else {
                    val claimName = disclosure.claimName!!
                    if (obj.containsKey(claimName)) {
                        builder.addError("Disclosed claim '$claimName' collides with existing claim in the containing object (RFC 9901 Section 5.1)")
                    }
                    if (disclosure.claimValue is JsonObject) {
                        validateDigestTree(
                            builder = builder,
                            obj = disclosure.claimValue,
                            referencedDigests = referencedDigests,
                            visitedDigests = visitedDigests,
                            hashToDisclosure = hashToDisclosure,
                            depth = depth + 1,
                            depthExceeded = depthExceeded,
                            visitedNodes = visitedNodes,
                            nodeBudgetExceeded = nodeBudgetExceeded,
                        )
                    } else if (disclosure.claimValue is JsonArray) {
                        validateArrayDigestTree(
                            builder = builder,
                            array = disclosure.claimValue,
                            referencedDigests = referencedDigests,
                            visitedDigests = visitedDigests,
                            hashToDisclosure = hashToDisclosure,
                            depth = depth + 1,
                            depthExceeded = depthExceeded,
                            visitedNodes = visitedNodes,
                            nodeBudgetExceeded = nodeBudgetExceeded,
                        )
                    }
                }
            }
        }

        for ((key, value) in obj) {
            if (key != "_sd" && key != "_sd_alg") {
                if (value is JsonObject) {
                    validateDigestTree(
                        builder = builder,
                        obj = value,
                        referencedDigests = referencedDigests,
                        visitedDigests = visitedDigests,
                        hashToDisclosure = hashToDisclosure,
                        depth = depth + 1,
                        depthExceeded = depthExceeded,
                        visitedNodes = visitedNodes,
                        nodeBudgetExceeded = nodeBudgetExceeded,
                    )
                } else if (value is JsonArray) {
                    validateArrayDigestTree(
                        builder = builder,
                        array = value,
                        referencedDigests = referencedDigests,
                        visitedDigests = visitedDigests,
                        hashToDisclosure = hashToDisclosure,
                        depth = depth + 1,
                        depthExceeded = depthExceeded,
                        visitedNodes = visitedNodes,
                        nodeBudgetExceeded = nodeBudgetExceeded,
                    )
                }
            }
        }
    }

    private fun validateArrayDigestTree(
        builder: ValidationResultBuilder,
        array: JsonArray,
        referencedDigests: MutableSet<String>,
        visitedDigests: MutableSet<String>,
        hashToDisclosure: Map<String, Disclosure>,
        depth: Int = 1,
        depthExceeded: BooleanArray = booleanArrayOf(false),
        visitedNodes: IntArray = intArrayOf(0),
        nodeBudgetExceeded: BooleanArray = booleanArrayOf(false),
    ) {
        if (++visitedNodes[0] > MAX_TRAVERSAL_NODES) {
            if (!nodeBudgetExceeded[0]) {
                nodeBudgetExceeded[0] = true
                builder.addError("Maximum SD-JWT traversal node count ($MAX_TRAVERSAL_NODES) exceeded")
            }
            return
        }
        if (depth > DEFAULT_MAX_JSON_DEPTH) {
            if (!depthExceeded[0]) {
                depthExceeded[0] = true
                builder.addError("Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded")
            }
            return
        }
        for (elem in array) {
            if (elem is JsonObject && elem.size == 1 && elem.containsKey("...")) {
                val digestElem = elem["..."]
                if (digestElem is JsonPrimitive && digestElem.isString) {
                    val digest = digestElem.content
                    referencedDigests.add(digest)
                    if (!visitedDigests.add(digest)) {
                        builder.addError("Circular disclosure reference detected for digest '$digest'")
                        continue
                    }
                    val disclosure = hashToDisclosure[digest]
                    if (disclosure != null) {
                        if (!disclosure.isArrayElement) {
                            builder.addError("Object property disclosure '${disclosure.claimName}' (digest $digest) is referenced in an array '...' element")
                        }
                        if (disclosure.claimValue is JsonObject) {
                            validateDigestTree(
                                builder = builder,
                                obj = disclosure.claimValue,
                                referencedDigests = referencedDigests,
                                visitedDigests = visitedDigests,
                                hashToDisclosure = hashToDisclosure,
                                depth = depth + 1,
                                depthExceeded = depthExceeded,
                                visitedNodes = visitedNodes,
                                nodeBudgetExceeded = nodeBudgetExceeded,
                            )
                        } else if (disclosure.claimValue is JsonArray) {
                            validateArrayDigestTree(
                                builder = builder,
                                array = disclosure.claimValue,
                                referencedDigests = referencedDigests,
                                visitedDigests = visitedDigests,
                                hashToDisclosure = hashToDisclosure,
                                depth = depth + 1,
                                depthExceeded = depthExceeded,
                                visitedNodes = visitedNodes,
                                nodeBudgetExceeded = nodeBudgetExceeded,
                            )
                        }
                    }
                } else {
                    builder.addError("Array digest element '...' is not a string primitive: $elem")
                }
            } else if (elem is JsonObject) {
                validateDigestTree(
                    builder = builder,
                    obj = elem,
                    referencedDigests = referencedDigests,
                    visitedDigests = visitedDigests,
                    hashToDisclosure = hashToDisclosure,
                    depth = depth + 1,
                    depthExceeded = depthExceeded,
                    visitedNodes = visitedNodes,
                    nodeBudgetExceeded = nodeBudgetExceeded,
                )
            } else if (elem is JsonArray) {
                validateArrayDigestTree(
                    builder = builder,
                    array = elem,
                    referencedDigests = referencedDigests,
                    visitedDigests = visitedDigests,
                    hashToDisclosure = hashToDisclosure,
                    depth = depth + 1,
                    depthExceeded = depthExceeded,
                    visitedNodes = visitedNodes,
                    nodeBudgetExceeded = nodeBudgetExceeded,
                )
            }
        }
    }

    /**
     * Checks if a disclosure path matches a requested path according to OpenID4VP section 7.1.
     *
     * The matching logic compares components at each index:
     * - A `null` value (JsonNull) in the requested path matches any non-negative integer array index in the disclosure path.
     * - String keys match string keys and non-negative integer indices match integer indices when equal.
     *
     * In addition, the two paths match if they are equal or if one is a prefix of the other (so that
     * ancestors and descendants are matched, satisfying the RFC 9901 section 7.2 requirement that parent
     * disclosures are preserved to allow traversing to nested children). Note that keeping an ancestor
     * disclosure whose value contains plain (non-selectively-disclosable) object members or array
     * elements reveals all of those plain members or elements on the wire; callers computing user
     * consent, risk classification, or audit logs must account for every revealed claim via
     * [filterWithRevealedClaims] or [getRevealedClaims].
     *
     * @param path the disclosure's component path.
     * @param pathToInclude the requested component path.
     * @return `true` if the disclosure path matches the requested path, `false` otherwise.
     */
    private fun pathMatches(path: JsonArray, pathToInclude: JsonArray): Boolean {
        if (path.isEmpty() || pathToInclude.isEmpty()) {
            return false
        }
        val minLen = minOf(path.size, pathToInclude.size)
        for (i in 0 until minLen) {
            if (!sdJwtPathComponentMatches(target = path[i], pattern = pathToInclude[i])) {
                return false
            }
        }
        return true
    }

    /**
     * Returns all concrete claims revealed by this [SdJwt] when processed without requiring
     * unresolved/withheld digests to be present.
     *
     * Non-empty containers that only held undisclosed `_sd` or `...` placeholders are omitted,
     * while genuinely empty `{}` or `[]` values are included. Array indices in [SdJwtRevealedClaim.path]
     * preserve their pre-redaction positions in the issuer-signed array.
     *
     * @return list of [SdJwtRevealedClaim] entries in traversal order.
     * @throws IllegalArgumentException if the SD-JWT structure or disclosures are invalid, contain
     *   duplicate digests or name collisions, violate RFC 9901 top-level claim restrictions, or
     *   exceed maximum nesting depth.
     */
    @Throws(IllegalArgumentException::class)
    fun getRevealedClaims(): List<SdJwtRevealedClaim> {
        val revealed = mutableListOf<SdJwtRevealedClaim>()
        val seenDigests = mutableSetOf<String>()
        val visitedNodes = intArrayOf(0)
        processObject(
            obj = jwtBody,
            hashToDisclosureString = hashToDisclosureString,
            path = mutableListOf(),
            depth = 1,
            seenDigests = seenDigests,
            visitedNodes = visitedNodes,
            insideDisclosure = false,
            visitor = { path, value, _, insideDisclosure ->
                val isLeaf = when (value) {
                    is JsonPrimitive -> true
                    is JsonObject -> value.isEmpty()
                    is JsonArray -> value.isEmpty()
                }
                if (isLeaf) {
                    revealed.add(
                        SdJwtRevealedClaim(
                            path = path,
                            value = value,
                            fromDisclosure = insideDisclosure,
                        )
                    )
                }
            }
        )
        return revealed
    }

    /**
     * Generates a new SD-JWT by filtering which claims should be included.
     *
     * The resulting SD-JWT will be constructed so it satisfies the requirement in section 7.2
     * which says that each disclosure's hash is either contained in the Issuer-signed JWT claims
     * or in the claim value of another disclosure. Concretely this may mean more disclosures
     * are included than requested via [pathsToInclude]. Furthermore, if a kept ancestor disclosure
     * carries plain (non-selectively-disclosable) object members or array elements, all of those
     * plain members or elements are revealed on the wire. Callers building consent prompts, risk
     * classifications, or audit logs should use [filterWithRevealedClaims] so every revealed claim
     * is surfaced.
     *
     * @param pathsToInclude list of paths describing which claims to include.
     * @return the resulting [SdJwt].
     * @throws IllegalArgumentException if the SD-JWT structure or disclosures are invalid or
     *   exceed maximum nesting depth.
     */
    suspend fun filter(
        pathsToInclude: List<JsonArray>
    ): SdJwt {
        return filter { path: JsonArray, value: JsonElement ->
            for (pathToInclude in pathsToInclude) {
                if (pathMatches(path, pathToInclude)) {
                    return@filter true
                }
            }
            false
        }
    }

    /**
     * Generates a new SD-JWT by filtering [pathsToInclude] and computes every concrete claim
     * actually revealed by the resulting [SdJwt].
     *
     * @param pathsToInclude list of paths describing which claims to include.
     * @return an [SdJwtFilterResult] containing the filtered [SdJwt] and its revealed claims.
     * @throws IllegalArgumentException if the SD-JWT structure or disclosures are invalid or
     *   exceed maximum nesting depth.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun filterWithRevealedClaims(
        pathsToInclude: List<JsonArray>
    ): SdJwtFilterResult {
        val filtered = filter(pathsToInclude)
        return SdJwtFilterResult(
            sdJwt = filtered,
            revealedClaims = filtered.getRevealedClaims(),
        )
    }

    /**
     * Generates a new SD-JWT by removing disclosures.
     *
     * The resulting SD-JWT will be constructed so it satisfies the requirement in section 7.2
     * which says that each disclosure's hash is either contained in the Issuer-signed JWT claims
     * or in the claim value of another disclosure. Concretely this may mean more disclosures
     * are included than requested via [includeDisclosure]. Furthermore, if a kept ancestor
     * disclosure carries plain (non-selectively-disclosable) object members or array elements, all
     * of those plain members or elements are revealed on the wire. Callers building consent prompts,
     * risk classifications, or audit logs should use [filterWithRevealedClaims] so every revealed
     * claim is surfaced.
     *
     * For example for fully recursive SD-JWT with the following claims
     * ```
     * {
     *   "age_over_or_equal": {
     *     "18": true,
     *     "21": false
     *  }
     *  ```
     * the hash for the disclosure of the `age_over_or_equal.18` is not included in the Issuer-signed
     * JWT claims, instead it's in the disclosure for the `age_over_or_equal` value.
     *
     * This implementation follows the rules for selection in OpenID4VP section 7.1.
     *
     * @param includeDisclosure a function to determine if a given disclosure should be included.
     * @return the resulting [SdJwt].
     * @throws IllegalArgumentException if the SD-JWT structure or disclosures are invalid or
     *   exceed maximum nesting depth.
     */
    suspend fun filter(
        includeDisclosure: (path: JsonArray, value: JsonElement) -> Boolean
    ): SdJwt {
        val disclosureHashIncludedInDisclosureString = mutableMapOf<String, String>()

        // Build up list of disclosures to keep, do it this way to preserve the order...
        //
        // At the same time build up `disclosureHashIncludedInDisclosureString` which
        // is used to top-off disclosureStringsToInclude with missing disclosures below.
        //
        val disclosureStringsToSkip = mutableSetOf<String>()
        val seenDigests = mutableSetOf<String>()
        val processNodes = intArrayOf(0)
        val collectNodes = intArrayOf(0)
        processObject(
            obj = jwtBody,
            hashToDisclosureString = hashToDisclosureString,
            path = mutableListOf(),
            depth = 1,
            seenDigests = seenDigests,
            visitedNodes = processNodes,
            visitor = { path, value, disclosureString, _ ->
                if (disclosureString != null) {
                    val include = includeDisclosure(path, value)
                    if (!include) {
                        disclosureStringsToSkip.add(disclosureString)
                    }

                    val disclosure = Json.decodeFromStringBounded(
                        JsonArray.serializer(),
                        disclosureString.fromBase64Url().decodeToString()
                    ).jsonArray
                    val disclosedValue = disclosure[disclosure.size - 1]
                    collectChildDisclosureHashes(
                        element = disclosedValue,
                        parentDisclosureString = disclosureString,
                        disclosureHashIncludedInDisclosureString = disclosureHashIncludedInDisclosureString,
                        depth = path.size + 1,
                        visitedNodes = collectNodes,
                    )
                }
            }
        )
        val includedSet = HashSet<String>(disclosures.size)
        val disclosureStringsToInclude = mutableListOf<String>()
        val queue = ArrayDeque<String>()
        for (disclosureString in disclosures) {
            if (disclosureString !in disclosureStringsToSkip && includedSet.add(disclosureString)) {
                disclosureStringsToInclude.add(disclosureString)
                queue.addLast(disclosureString)
            }
        }

        // It's possible that the user selected disclosures that aren't referenced in the top-level "_sd"
        // array of hashes. Propagate parent requirements in linear time.
        while (queue.isNotEmpty()) {
            val disclosureString = queue.removeFirst()
            val hash = Crypto.digest(digestAlg, disclosureString.encodeToByteString()).toBase64Url()
            val parentDisclosure = disclosureHashIncludedInDisclosureString[hash]
            if (parentDisclosure != null && includedSet.add(parentDisclosure)) {
                disclosureStringsToInclude.add(parentDisclosure)
                queue.addLast(parentDisclosure)
            }
        }

        val sb = StringBuilder("$header.$body.$signature~")
        disclosureStringsToInclude.forEach { sb.append("$it~") }
        return fromCompactSerialization(sb.toString())
    }

    /**
     * Generates a new SD-JWT by filtering with [includeDisclosure] and computes every concrete
     * claim actually revealed by the resulting [SdJwt].
     *
     * @param includeDisclosure a function to determine if a given disclosure should be included.
     * @return an [SdJwtFilterResult] containing the filtered [SdJwt] and its revealed claims.
     * @throws IllegalArgumentException if the SD-JWT structure or disclosures are invalid or
     *   exceed maximum nesting depth.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun filterWithRevealedClaims(
        includeDisclosure: (path: JsonArray, value: JsonElement) -> Boolean
    ): SdJwtFilterResult {
        val filtered = filter(includeDisclosure)
        return SdJwtFilterResult(
            sdJwt = filtered,
            revealedClaims = filtered.getRevealedClaims(),
        )
    }

    /**
     * Presents an SD-JWT to a verifier, using SD-JWT's associated signing key.
     *
     * This generates a SD-JWT+KB from the SD-JWT by simply appending a Key-Binding JWT.
     *
     * @param signingKey private key associated with this SD-JWT.
     * @param nonce the nonce, obtained from the verifier.
     * @param audience the audience, obtained from the verifier.
     * @param creationTime the time the presentation was made.
     * @param kbJwtAlgorithmHeader optional explicit JOSE `alg` header override for the Key Binding
     *   JWT, or `null` to use the signing key's default JOSE algorithm.
     * @param additionalClaimBuilderAction builder block to add extra claims into SD-JWT+KB body.
     * @return an [SdJwtKb] containing this SD-JWT and the generated Key-Binding JWT.
     * @throws IllegalArgumentException if [signingKey] does not match `cnf` or if
     *   [kbJwtAlgorithmHeader] is incompatible with [signingKey].
     */
    suspend fun present(
        signingKey: AsymmetricKey,
        nonce: String,
        audience: String,
        creationTime: Instant = Clock.System.now(),
        kbJwtAlgorithmHeader: String? = null,
        additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit = {}
    ): SdJwtKb {
        require(signingKey.publicKey == this.kbKey) {
            "Public part of signing key does not match key in `cnf` claim"
        }
        if (kbJwtAlgorithmHeader != null) {
            val pubKey = signingKey.publicKey
            val isCompatible = if (pubKey is EcPublicKey && pubKey.curve.supportsSigning) {
                kbJwtAlgorithmHeader == pubKey.curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier ||
                    kbJwtAlgorithmHeader == pubKey.curve.defaultSigningAlgorithm.joseAlgorithmIdentifier
            } else {
                signingKey.algorithm.isSigning &&
                    kbJwtAlgorithmHeader == signingKey.algorithm.joseAlgorithmIdentifier
            }
            require(isCompatible) {
                "kbJwtAlgorithmHeader '$kbJwtAlgorithmHeader' is incompatible with signing key"
            }
        }
        val kbJwt = buildJwt(
            type = "kb+jwt",
            key = signingKey,
            header = {
                kbJwtAlgorithmHeader?.let { put("alg", it) }
            },
            creationTime = creationTime
        ) {
            put("nonce", nonce)
            put("aud", audience)
            put("sd_hash", Crypto.digest(digestAlg, compactSerialization.encodeToByteString()).toBase64Url())
            additionalClaimBuilderAction.invoke(this)
        }
        return SdJwtKb.fromCompactSerialization(compactSerialization + kbJwt)
    }

    /**
     * Delegates this SD-JWT by creating a Key Binding SD-JWT (`KB-SD-JWT`) signed by the key in
     * this SD-JWT's `cnf` claim (or in `delegate_payload[0].cnf` for a Trusted Agent Provider root
     * SD-JWT), returning a [DelegatedSdJwt].
     *
     * @param signingKey private key matching the `cnf` key of this SD-JWT.
     * @param nonce the nonce, obtained from the verifier or next delegate.
     * @param audience the audience, obtained from the verifier or next delegate.
     * @param delegatePayloads one or more delegated payload entries to bind into `delegate_payload`.
     * @param digestAlgorithm digest algorithm to use for `_sd_alg` and `delegate_payload`
     *   disclosure digests; defaults to [Algorithm.SHA256].
     * @param useIssuerJwtHash if `true`, binds using `issuer_jwt_hash` over the issuer-signed JWT
     *   only so subsequent delegates may redact root disclosures; if `false` (default), binds using
     *   `sd_hash` over this SD-JWT and its disclosures.
     * @param type optional `typ` header override (`"kb+sd-jwt"`, `"kb-sd-jwt+kb"`, or
     *   `"kb+sd-jwt+kb"`). When `null` (default), automatically selects `"kb-sd-jwt+kb"` if any
     *   payload in [delegatePayloads] contains a `cnf` claim, or `"kb+sd-jwt"` otherwise.
     * @param kbJwtAlgorithmHeader optional explicit JOSE `alg` header override for the new
     *   `KB-SD-JWT`, or `null` to use the signing key's default JOSE algorithm — the override a
     *   verifier's `kb-jwt_alg_values` selected, so a delegation meets the same allowlist an
     *   ordinary presentation does.
     * @param creationTime timestamp (`iat`) for the KB-SD-JWT.
     * @param random [Random] source used for generating salts for clear payloads.
     * @param saltSizeNumBits salt size in bits (at least 128 and a multiple of 8).
     * @param additionalClaimBuilderAction optional builder to add extra claims (such as OpenID4VP
     *   `transaction_data_hashes` or ISO 18013-5 transaction response claims) to the KB-SD-JWT
     *   body.
     * @return the resulting [DelegatedSdJwt].
     * @throws IllegalArgumentException if [delegatePayloads] is empty, [signingKey] does not match
     *   the `cnf` key, [type] is incompatible with `cnf` presence, [kbJwtAlgorithmHeader] is
     *   incompatible with [signingKey], extra claims collide with reserved KB-SD-JWT claims, or
     *   any payload/disclosure is malformed.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun delegate(
        signingKey: AsymmetricKey,
        nonce: String,
        audience: String,
        delegatePayloads: List<DelegatePayload>,
        digestAlgorithm: Algorithm = Algorithm.SHA256,
        useIssuerJwtHash: Boolean = false,
        type: String? = null,
        kbJwtAlgorithmHeader: String? = null,
        creationTime: Instant = Clock.System.now(),
        random: Random = Crypto.secureRandom,
        saltSizeNumBits: Int = 128,
        additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit = {},
    ): DelegatedSdJwt = DelegatedSdJwt.createFirstHop(
        rootSdJwt = this,
        signingKey = signingKey,
        nonce = nonce,
        audience = audience,
        delegatePayloads = delegatePayloads,
        digestAlgorithm = digestAlgorithm,
        useIssuerJwtHash = useIssuerJwtHash,
        type = type,
        kbJwtAlgorithmHeader = kbJwtAlgorithmHeader,
        creationTime = creationTime,
        random = random,
        saltSizeNumBits = saltSizeNumBits,
        additionalClaimBuilderAction = additionalClaimBuilderAction,
    )

    companion object {
        /**
         * Returns `true` if [requestedPath] covers [revealedPath].
         *
         * A requested path covers a revealed path when [requestedPath] is a non-empty prefix of
         * [revealedPath] (or has the same length) and every component matches (`JsonNull` matches
         * any non-negative integer index, string keys match equal strings, and non-negative integer
         * indices match equal integer indices).
         *
         * @param requestedPath the requested claim path pointer.
         * @param revealedPath a concrete revealed claim path from [getRevealedClaims].
         * @return `true` if [revealedPath] falls under [requestedPath], `false` otherwise.
         */
        fun requestedPathCovers(requestedPath: JsonArray, revealedPath: JsonArray): Boolean {
            if (requestedPath.isEmpty() || requestedPath.size > revealedPath.size) {
                return false
            }
            for (i in 0 until requestedPath.size) {
                if (!sdJwtPathComponentMatches(target = revealedPath[i], pattern = requestedPath[i])) {
                    return false
                }
            }
            return true
        }

        internal const val MAX_DISCLOSURES = 1024
        internal const val MAX_TRAVERSAL_NODES = 10_000

        /**
         * Creates a [SdJwt] from compact serialization.
         *
         * @param compactSerialization the compact serialization of the SD-JWT.
         * @return a [SdJwt] instance.
         * @throws IllegalArgumentException if the compact serialization is malformed or exceeds the
         *   maximum JSON nesting depth or disclosure limit.
         */
        suspend fun fromCompactSerialization(
            compactSerialization: String,
        ): SdJwt {
            if (!compactSerialization.endsWith('~')) {
                throw IllegalArgumentException("Given compact serialization doesn't end with ~")
            }

            val splits = compactSerialization.split("~")
            require(splits.size - 2 <= MAX_DISCLOSURES) {
                "SD-JWT exceeds maximum number of disclosures ($MAX_DISCLOSURES)"
            }
            val jwtSplits = splits[0].split(".")
            if (jwtSplits.size != 3) {
                throw IllegalArgumentException("JWT in SD-JWT didn't consist of three parts: ${splits[0]}")
            }
            val header = jwtSplits[0]
            val body = jwtSplits[1]
            val signature = jwtSplits[2]

            checkJsonNestingDepth(header.fromBase64Url().decodeToString())
            val jwtBody = Json.decodeFromStringBounded(JsonObject.serializer(), body.fromBase64Url().decodeToString())
            val digestAlg = jwtBody["_sd_alg"]?.let {
                Algorithm.fromHashAlgorithmIdentifier(it.jsonPrimitive.content)
            } ?: Algorithm.SHA256

            val htds = mutableMapOf<String, String>()
            for (n in IntRange(1, splits.size - 2)) {
                val disclosureString = splits[n]
                val hash = Crypto.digest(digestAlg, disclosureString.encodeToByteString()).toBase64Url()
                if (htds.put(hash, disclosureString) != null) {
                    throw IllegalArgumentException("Duplicate disclosure in SD-JWT")
                }
            }
            return SdJwt(
                compactSerialization = compactSerialization,
                digestAlg = digestAlg,
                jwtBody = jwtBody,
                header = header,
                body = body,
                signature = signature,
                hashToDisclosureString = htds
            )
        }

        /**
         * Defensively validates a compact serialization string for an SD-JWT according to RFC 9901.
         *
         * @param compactSerialization the compact serialization string.
         * @param now reference time to check expiration and validity windows, or `null` to skip.
         * @return a [ValidationResult] containing any errors or warnings.
         */
        suspend fun validate(
            compactSerialization: String,
            now: Instant? = Clock.System.now()
        ): ValidationResult = buildValidationResult {
            val sdJwt = validateCompactSerializationStructure(this, compactSerialization)
            if (sdJwt != null) {
                addAll(sdJwt.validate(now))
            }
        }

        /**
         * Defensively validates a compact serialization string for an SD-JWT VC according to the
         * SD-JWT VC specification.
         *
         * @param compactSerialization the compact serialization string.
         * @param expectedVct the expected Verifiable Credential Type, or `null`.
         * @param now reference time to check expiration and validity windows, or `null` to skip.
         * @return a [ValidationResult] containing any errors or warnings.
         */
        suspend fun validateVc(
            compactSerialization: String,
            expectedVct: String? = null,
            now: Instant? = Clock.System.now()
        ): ValidationResult = buildValidationResult {
            val sdJwt = validateCompactSerializationStructure(this, compactSerialization)
            if (sdJwt != null) {
                addAll(sdJwt.validateVc(expectedVct, now))
            }
        }

        private suspend fun validateCompactSerializationStructure(
            builder: ValidationResultBuilder,
            compactSerialization: String
        ): SdJwt? {
            if (!compactSerialization.endsWith('~')) {
                builder.addError("SD-JWT compact serialization must end with '~'")
                return null
            }
            val splits = compactSerialization.split("~")
            if (splits.size - 2 > MAX_DISCLOSURES) {
                builder.addError("SD-JWT exceeds maximum number of disclosures ($MAX_DISCLOSURES)")
                return null
            }
            val jwtSplits = splits[0].split(".")
            if (jwtSplits.size != 3) {
                builder.addError("JWS in SD-JWT does not consist of three parts (header, body, signature)")
                return null
            }
            val headerStr = jwtSplits[0]
            val bodyStr = jwtSplits[1]

            try {
                Json.decodeFromStringBounded(JsonObject.serializer(), headerStr.fromBase64Url().decodeToString())
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                builder.addError("Failed to decode JWS header from base64url/JSON: ${e.message}")
            }
            try {
                Json.decodeFromStringBounded(JsonObject.serializer(), bodyStr.fromBase64Url().decodeToString())
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                builder.addError("Failed to decode JWS payload from base64url/JSON: ${e.message}")
            }

            for (n in 1 until (splits.size - 1)) {
                val discStr = splits[n]
                builder.addAll(Disclosure.validate(discStr))
            }

            return try {
                fromCompactSerialization(compactSerialization)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                builder.addError("Failed to parse SD-JWT: ${e.message}")
                null
            }
        }

        private fun toCompactSerialization(
            jwt: String,
            disclosures: List<JsonArray>
        ): String {
            val sb = StringBuilder()
            sb.append(jwt)
            sb.append('~')
            for (disclosure in disclosures) {
                sb.append(disclosure.toString().encodeToByteString().toBase64Url())
                sb.append('~')
            }
            return sb.toString()
        }

        /**
         * Resolves RFC 9901 selective disclosures inside [jsonObject].
         *
         * Each disclosure string in [disclosures] is hashed with [digestAlgorithm] and matched
         * against `_sd` and `{"...": digest}` placeholders inside [jsonObject] recursively. Every
         * disclosure in [disclosures] must be referenced exactly once, and when
         * [allowUnresolvedDigests] is `false` (the default), every digest inside [jsonObject] must
         * resolve to a disclosure in [disclosures].
         *
         * @param jsonObject the JSON object containing `_sd` or `{"...": digest}` placeholders.
         * @param disclosures base64url-encoded RFC 9901 disclosure strings.
         * @param digestAlgorithm the digest algorithm used to hash [disclosures].
         * @param allowUnresolvedDigests whether digests without a matching disclosure are
         *   permitted as decoy or undisclosed entries; defaults to `false`.
         * @return the resolved [JsonObject] with disclosures expanded and `_sd` / `_sd_alg`
         *   removed.
         * @throws IllegalArgumentException if any disclosure is empty, contains `~`, duplicated,
         *   malformed, unreferenced, or referenced more than once, if maximum nesting depth is
         *   exceeded, or if [allowUnresolvedDigests] is `false` and a digest in [jsonObject] has
         *   no matching disclosure.
         * @throws CancellationException if the coroutine is cancelled.
         */
        @Throws(IllegalArgumentException::class, CancellationException::class)
        suspend fun resolveDisclosures(
            jsonObject: JsonObject,
            disclosures: List<String>,
            digestAlgorithm: Algorithm = Algorithm.SHA256,
            allowUnresolvedDigests: Boolean = false,
        ): JsonObject {
            require(disclosures.size <= MAX_DISCLOSURES) {
                "SD-JWT exceeds maximum number of disclosures ($MAX_DISCLOSURES)"
            }
            val htds = mutableMapOf<String, String>()
            for (disclosureString in disclosures) {
                require(disclosureString.isNotEmpty() && '~' !in disclosureString) {
                    "Disclosure cannot be empty or contain '~'"
                }
                val hash = Crypto.digest(digestAlgorithm, disclosureString.encodeToByteString()).toBase64Url()
                require(htds.put(hash, disclosureString) == null) {
                    "Duplicate disclosure in disclosure list"
                }
            }
            val referencedDisclosureStrings = mutableSetOf<String>()
            val seenDigests = mutableSetOf<String>()
            val visitedNodes = intArrayOf(0)
            val resolved = processObject(
                obj = jsonObject,
                hashToDisclosureString = htds,
                path = mutableListOf(),
                depth = 1,
                seenDigests = seenDigests,
                visitedNodes = visitedNodes,
                allowUnresolvedDigests = allowUnresolvedDigests,
                enforceTopLevelClaimRestrictions = false,
                visitor = { _, _, disclosure, _ ->
                    if (disclosure != null && !referencedDisclosureStrings.add(disclosure)) {
                        throw IllegalArgumentException("Disclosure referenced more than once")
                    }
                }
            )
            require(referencedDisclosureStrings.size == htds.size) {
                "Contains unreferenced disclosures (referenced ${referencedDisclosureStrings.size} of ${htds.size})"
            }
            return resolved
        }

        internal suspend fun applyDisclosureMetadata(
            claims: JsonObject,
            disclosureMetadata: DisclosureMetadata,
            digestAlgorithm: Algorithm,
            random: Random,
            saltSizeNumBits: Int,
            disclosures: MutableList<JsonArray>,
        ): JsonObject {
            require("_sd" !in claims) {
                "Cannot include '_sd' claim when supplying explicit DisclosureMetadata"
            }
            require("cnf" !in disclosureMetadata.claimNames) {
                "Claim 'cnf' cannot be selectively disclosed"
            }
            return buildJsonObject {
                mergeAndDiscloseJsonObject(
                    disclosures = disclosures,
                    claims = claims,
                    digestAlgorithm = digestAlgorithm,
                    random = random,
                    saltSizeNumBits = saltSizeNumBits,
                    explicitMetadata = disclosureMetadata,
                    keepCnfClear = true,
                )
            }
        }

        /**
         * Creates a SD-JWT.
         *
         * This implementation uses [DisclosureMetadata] in the "_sd" claim of each nested
         * JsonObject in the [claims] parameter to describe which claims to disclose.
         *
         * Note: this variant with [String] instead of [JsonObject] only exists for interoperability with Swift.
         *
         * @param issuerKey the key to sign the issuerSigned JWT with. If this is a [AsymmetricKey.X509Certified]
         *   the certificate chain will be included in the `x5c` claim and always be disclosed.
         * @param kbKey if set, a `cnf` claim with this public key will be included in the Issuer-signed JWT.
         * @param claims the object with claims that can be selectively disclosed.
         * @param digestAlgorithm the hash algorithm to use, e.g. [Algorithm.SHA256].
         * @param random the [Random] to use to generate salts.
         * @param saltSizeNumBits number of bits to use for each salt.
         * @param creationTime the time the SD-JWT was created, pass [Instant.DISTANT_PAST] to not set `iat` claim.
         * @param expiresIn the duration in which the SD-JWT expire or `null`.
         * @return the created [SdJwt].
         * @throws IllegalArgumentException if [claims] attempts to selectively disclose a reserved
         *   claim (`iss`, `exp`, `nbf`, `cnf`, `aud`, `vct`, `vct#integrity`, `status`) or
         *   includes structural SD-JWT keys (`_sd_alg`, `...`).
         */
        suspend fun createFromMetadata(
            issuerKey: AsymmetricKey,
            kbKey: PublicKey?,
            claims: String,
            digestAlgorithm: Algorithm = Algorithm.SHA256,
            random: Random = Crypto.secureRandom,
            saltSizeNumBits: Int = 128,
            creationTime: Instant = Instant.DISTANT_PAST,
            expiresIn: Duration? = null
        ): SdJwt {
            return createFromMetadata(
                issuerKey = issuerKey,
                kbKey = kbKey,
                claims = Json.decodeFromStringBounded(JsonObject.serializer(), claims),
                digestAlgorithm = digestAlgorithm,
                random = random,
                saltSizeNumBits = saltSizeNumBits,
                creationTime = creationTime,
                expiresIn = expiresIn
            )
        }

        /**
         * Creates a SD-JWT.
         *
         * This implementation uses [DisclosureMetadata] in the "_sd" claim of each nested
         * JsonObject in the [claims] parameter to describe which claims to disclose.
         *
         * @param issuerKey the key to sign the issuerSigned JWT with. If this is a [AsymmetricKey.X509Certified]
         *   the certificate chain will be included in the `x5c` claim and always be disclosed.
         * @param kbKey if set, a `cnf` claim with this public key will be included in the Issuer-signed JWT.
         * @param claims the object with claims that can be selectively disclosed.
         * @param digestAlgorithm the hash algorithm to use, e.g. [Algorithm.SHA256].
         * @param random the [Random] to use to generate salts.
         * @param saltSizeNumBits number of bits to use for each salt.
         * @param creationTime the time the SD-JWT was created, pass [Instant.DISTANT_PAST] to not set `iat` claim.
         * @param expiresIn the duration in which the SD-JWT expire or `null`.
         * @return the created [SdJwt].
         * @throws IllegalArgumentException if [claims] attempts to selectively disclose a reserved
         *   claim (`iss`, `exp`, `nbf`, `cnf`, `aud`, `vct`, `vct#integrity`, `status`) or
         *   includes structural SD-JWT keys (`_sd_alg`, `...`).
         */
        suspend fun createFromMetadata(
            issuerKey: AsymmetricKey,
            kbKey: PublicKey?,
            claims: JsonObject,
            digestAlgorithm: Algorithm = Algorithm.SHA256,
            random: Random = Crypto.secureRandom,
            saltSizeNumBits: Int = 128,
            creationTime: Instant = Instant.DISTANT_PAST,
            expiresIn: Duration? = null
        ): SdJwt {
            require(claims["iss"] != null) { "Must include `iss`" }

            val disclosures = mutableListOf<JsonArray>()
            val jwt = buildJwt(
                type = "dc+sd-jwt",
                key = issuerKey,
                creationTime = creationTime,
                expiresIn = expiresIn
            ) {
                mergeAndDiscloseJsonObject(
                    disclosures = disclosures,
                    claims = claims,
                    digestAlgorithm = digestAlgorithm,
                    random = random,
                    saltSizeNumBits = saltSizeNumBits,
                    enforceTopLevelReservedClaims = true,
                )

                put("_sd_alg", JsonPrimitive(digestAlgorithm.hashAlgorithmName))

                val kbKeyJwk = kbKey?.toJwk()
                if (kbKeyJwk != null) {
                    putJsonObject("cnf") {
                        put("jwk", kbKeyJwk)
                    }
                }
            }

            return fromCompactSerialization(toCompactSerialization(jwt, disclosures))
        }

        private suspend fun JsonObjectBuilder.mergeAndDiscloseJsonObject(
            disclosures: MutableList<JsonArray>,
            claims: JsonObject,
            digestAlgorithm: Algorithm,
            random: Random,
            saltSizeNumBits: Int,
            explicitMetadata: DisclosureMetadata? = null,
            keepCnfClear: Boolean = false,
            enforceTopLevelReservedClaims: Boolean = false,
            depth: Int = 1,
        ): JsonObjectBuilder {
            if (depth > DEFAULT_MAX_JSON_DEPTH) {
                throw IllegalArgumentException(
                    "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
                )
            }

            val disclosureMetadata = explicitMetadata ?: claims["_sd"]?.jsonObject?.toDisclosureMetadata()

            if (enforceTopLevelReservedClaims && depth == 1 && disclosureMetadata != null) {
                for (name in disclosureMetadata.claimNames) {
                    if (name in CLAIMS_THAT_CANNOT_BE_DISCLOSED || name in RESERVED_SD_JWT_STRUCTURAL_KEYS) {
                        throw IllegalArgumentException("Claim '$name' cannot be selectively disclosed")
                    }
                }
                for (arrayDisc in disclosureMetadata.arrayDisclosures) {
                    val name = arrayDisc.claimName
                    if (name in CLAIMS_THAT_CANNOT_BE_DISCLOSED || name in RESERVED_SD_JWT_STRUCTURAL_KEYS) {
                        throw IllegalArgumentException("Claim '$name' cannot be selectively disclosed")
                    }
                }
            }

            val claimDisclosures = mutableListOf<JsonArray>()

            for (claim in claims) {
                if (claim.key == "_sd") continue

                if (keepCnfClear && claim.key == "cnf") {
                    put(claim.key, claim.value)
                    continue
                }

                if (enforceTopLevelReservedClaims && depth == 1) {
                    if (claim.key == "_sd_alg" || claim.key == "...") {
                        throw IllegalArgumentException("Claim '${claim.key}' cannot be included in claims")
                    }
                    if (claim.key in CLAIMS_THAT_CANNOT_BE_DISCLOSED) {
                        if (claim.value.containsJsonKey("_sd")) {
                            throw IllegalArgumentException(
                                "Reserved claim '${claim.key}' cannot contain '_sd' disclosure metadata"
                            )
                        }
                        put(claim.key, claim.value)
                        continue
                    }
                }

                val updatedClaimValue = claim.value.extractDisclosures(
                    claim.key,
                    disclosures,
                    disclosureMetadata,
                    digestAlgorithm,
                    random,
                    saltSizeNumBits,
                    depth,
                )
                if (disclosureMetadata.isClaimSelectivelyDisclosable(claim.key)) {
                    val disclosure = updatedClaimValue.toClaimDisclosure(
                        claim.key,
                        random.getRandomSalt(saltSizeNumBits)
                    )
                    claimDisclosures.add(disclosure)
                    disclosures.add(disclosure)
                } else {
                    put(claim.key, updatedClaimValue)
                }
            }

            putClaimDisclosureDigests(claimDisclosures, digestAlgorithm)

            return this
        }

        private suspend fun JsonElement.extractDisclosures(
            claimName: String,
            disclosures: MutableList<JsonArray>,
            disclosureMetadata: DisclosureMetadata?,
            digestAlgorithm: Algorithm,
            random: Random,
            saltSizeNumBits: Int,
            depth: Int = 1,
        ): JsonElement {
            return when (this) {
                is JsonPrimitive -> this
                is JsonObject -> buildJsonObject {
                    mergeAndDiscloseJsonObject(
                        disclosures = disclosures,
                        claims = this@extractDisclosures,
                        digestAlgorithm = digestAlgorithm,
                        random = random,
                        saltSizeNumBits = saltSizeNumBits,
                        depth = depth + 1,
                    )
                }
                is JsonArray -> {
                    if (depth + 1 > DEFAULT_MAX_JSON_DEPTH) {
                        throw IllegalArgumentException(
                            "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
                        )
                    }
                    JsonArray(
                        this.jsonArray.mapIndexed { index, element ->
                            val claimValue = element.extractDisclosures(
                                claimName = claimName,
                                disclosures = disclosures,
                                disclosureMetadata = disclosureMetadata,
                                digestAlgorithm = digestAlgorithm,
                                random = random,
                                saltSizeNumBits = saltSizeNumBits,
                                depth = depth + 1,
                            )
                            if (disclosureMetadata.isIndexSelectivelyDisclosable(
                                    claimName,
                                    index
                                )
                            ) {
                                val disclosure = claimValue.toArrayDisclosure(
                                    random.getRandomSalt(saltSizeNumBits)
                                )
                                disclosures.add(disclosure)
                                disclosure.toArrayDigestElement(digestAlgorithm)
                            } else {
                                claimValue
                            }
                        })
                }
            }
        }

        /**
         * Creates a SD-JWT.
         *
         * This implementation uses recursive disclosures for all claims in the [claims] parameter.
         *
         * Note: this variant with [String] instead of [JsonObject] only exists for interoperability with Swift.
         *
         * @param issuerKey the key to sign the issuerSigned JWT with. If this is a [AsymmetricKey.X509Certified]
         *   the certificate chain will be included in the `x5c` claim and always be disclosed.
         * @param kbKey if set, a `cnf` claim with this public key will be included in the Issuer-signed JWT.
         * @param claims the object with claims that can be selectively disclosed.
         * @param nonSdClaims claims to include in the Issuer-signed JWT which are always disclosed. This must at least
         *   include the `iss` claim and may include more such as `vct`, `sub`, `iat`, `nbf`, `exp`.
         * @param digestAlgorithm the hash algorithm to use, e.g. [Algorithm.SHA256].
         * @param random the [Random] to use to generate salts.
         * @param saltSizeNumBits number of bits to use for each salt.
         * @param creationTime the time the SD-JWT was created, pass [Instant.DISTANT_PAST] to not set `iat` claim.
         * @param expiresIn the duration in which the SD-JWT expire or `null`.
         * @param type the type of the SD-JWT in the JWS `typ` header parameter, defaults to `"dc+sd-jwt"`.
         * @return the created [SdJwt].
         * @throws IllegalArgumentException if [claims] contains a reserved claim (`iss`, `exp`, `nbf`,
         *   `cnf`, `aud`, `vct`, `vct#integrity`, `status`) or structural SD-JWT key (`_sd`, `_sd_alg`, `...`).
         */
        suspend fun create(
            issuerKey: AsymmetricKey,
            kbKey: PublicKey?,
            claims: String,
            nonSdClaims: String,
            digestAlgorithm: Algorithm = Algorithm.SHA256,
            random: Random = Crypto.secureRandom,
            saltSizeNumBits: Int = 128,
            creationTime: Instant = Instant.DISTANT_PAST,
            expiresIn: Duration? = null,
            type: String = "dc+sd-jwt"
        ): SdJwt {
            return create(
                issuerKey = issuerKey,
                kbKey = kbKey,
                claims = Json.decodeFromStringBounded(JsonObject.serializer(), claims),
                nonSdClaims = Json.decodeFromStringBounded(JsonObject.serializer(), nonSdClaims),
                digestAlgorithm = digestAlgorithm,
                random = random,
                saltSizeNumBits = saltSizeNumBits,
                creationTime = creationTime,
                expiresIn = expiresIn,
                type = type
            )
        }

        /**
         * Creates a SD-JWT.
         *
         * This implementation uses recursive disclosures for all claims in the [claims] parameter.
         *
         * @param issuerKey the key to sign the issuerSigned JWT with. If this is a [AsymmetricKey.X509Certified]
         *   the certificate chain will be included in the `x5c` claim and always be disclosed.
         * @param kbKey if set, a `cnf` claim with this public key will be included in the Issuer-signed JWT.
         * @param claims the object with claims that can be selectively disclosed.
         * @param nonSdClaims claims to include in the Issuer-signed JWT which are always disclosed. This must at least
         *   include the `iss` claim and may include more such as `vct`, `sub`, `iat`, `nbf`, `exp`.
         * @param digestAlgorithm the hash algorithm to use, e.g. [Algorithm.SHA256].
         * @param random the [Random] to use to generate salts.
         * @param saltSizeNumBits number of bits to use for each salt.
         * @param creationTime the time the SD-JWT was created, pass [Instant.DISTANT_PAST] to not set `iat` claim.
         * @param expiresIn the duration in which the SD-JWT expire or `null`.
         * @param type the type of the SD-JWT in the JWS `typ` header parameter, defaults to `"dc+sd-jwt"`.
         * @return the created [SdJwt].
         * @throws IllegalArgumentException if [claims] contains a reserved claim (`iss`, `exp`, `nbf`,
         *   `cnf`, `aud`, `vct`, `vct#integrity`, `status`) or structural SD-JWT key (`_sd`, `_sd_alg`, `...`).
         */
        suspend fun create(
            issuerKey: AsymmetricKey,
            kbKey: PublicKey?,
            claims: JsonObject,
            nonSdClaims: JsonObject,
            digestAlgorithm: Algorithm = Algorithm.SHA256,
            random: Random = Crypto.secureRandom,
            saltSizeNumBits: Int = 128,
            creationTime: Instant = Instant.DISTANT_PAST,
            expiresIn: Duration? = null,
            type: String = "dc+sd-jwt"
        ): SdJwt {
            require(nonSdClaims["iss"] != null) { "Must include `iss` claim in nonSdClaims" }

            // TODO: add support for decoy digests.

            val disclosures = mutableListOf<JsonArray>()

            val jwt = buildJwt(
                type = type,
                key = issuerKey,
                creationTime = creationTime,
                expiresIn = expiresIn
            ) {
                for (claim in nonSdClaims) {
                    put(claim.key, claim.value)
                }

                val hashes = mutableListOf<String>()
                for (claim in claims) {
                    if (claim.key in CLAIMS_THAT_CANNOT_BE_DISCLOSED ||
                        claim.key in RESERVED_SD_JWT_STRUCTURAL_KEYS
                    ) {
                        throw IllegalArgumentException("Claim '${claim.key}' cannot be disclosed")
                    }
                    insertClaim(
                        disclosures = disclosures,
                        hashes = hashes,
                        random = random,
                        saltSizeNumBits = saltSizeNumBits,
                        digestAlg = digestAlgorithm,
                        claimName = claim.key,
                        claimValue = claim.value,
                        depth = 2,
                    )
                }
                if (hashes.isNotEmpty()) {
                    putJsonArray("_sd") {
                        for (hash in hashes) {
                            add(JsonPrimitive(hash))
                        }
                    }
                }

                put("_sd_alg", JsonPrimitive(digestAlgorithm.hashAlgorithmName))

                val kbKeyJwk = kbKey?.toJwk()
                if (kbKeyJwk != null) {
                    putJsonObject("cnf") {
                        put("jwk", kbKeyJwk)
                    }
                }
            }
            return fromCompactSerialization(toCompactSerialization(jwt, disclosures))
        }
    }
}

private suspend fun insertClaim(
    disclosures: MutableList<JsonArray>,
    hashes: MutableList<String>,
    random: Random,
    saltSizeNumBits: Int,
    digestAlg: Algorithm,
    claimName: String?,
    claimValue: JsonElement,
    depth: Int = 2,
) {
    if (claimValue is JsonPrimitive) {
        val disclosure = buildJsonArray {
            add(JsonPrimitive(random.getRandomSalt(saltSizeNumBits)))
            claimName?.let { add(JsonPrimitive(it)) }
            add(claimValue)
        }
        val disclosureString = disclosure.toString().encodeToByteString().toBase64Url()
        val hash = Crypto.digest(digestAlg, disclosureString.encodeToByteString()).toBase64Url()
        disclosures.add(disclosure)
        hashes.add(hash)
    } else if (claimValue is JsonObject) {
        if (depth > DEFAULT_MAX_JSON_DEPTH) {
            throw IllegalArgumentException(
                "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
            )
        }
        val subClaimHashes = mutableListOf<String>()
        for ((subClaimName, subClaimValue) in claimValue.entries) {
            insertClaim(
                disclosures = disclosures,
                hashes = subClaimHashes,
                random = random,
                saltSizeNumBits = saltSizeNumBits,
                digestAlg = digestAlg,
                claimName = subClaimName,
                claimValue = subClaimValue,
                depth = depth + 1,
            )
        }
        val mappedClaimValue = buildJsonObject {
            if (subClaimHashes.isNotEmpty()) {
                putJsonArray("_sd") {
                    subClaimHashes.forEach { add(JsonPrimitive(it)) }
                }
            }
        }
        val disclosure = buildJsonArray {
            add(JsonPrimitive(random.getRandomSalt(saltSizeNumBits)))
            claimName?.let { add(JsonPrimitive(it)) }
            add(mappedClaimValue)
        }
        val disclosureString = disclosure.toString().encodeToByteString().toBase64Url()
        val hash = Crypto.digest(digestAlg, disclosureString.encodeToByteString()).toBase64Url()
        disclosures.add(disclosure)
        hashes.add(hash)
    } else if (claimValue is JsonArray) {
        if (depth > DEFAULT_MAX_JSON_DEPTH) {
            throw IllegalArgumentException(
                "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
            )
        }
        val mappedClaimValue = buildJsonArray {
            for (arrayElemValue in claimValue) {
                val subClaimHashes = mutableListOf<String>()
                insertClaim(
                    disclosures = disclosures,
                    hashes = subClaimHashes,
                    random = random,
                    saltSizeNumBits = saltSizeNumBits,
                    digestAlg = digestAlg,
                    claimName = null,
                    claimValue = arrayElemValue,
                    depth = depth + 1,
                )
                addJsonObject {
                    put("...", JsonPrimitive(subClaimHashes[0]))
                }
            }
        }
        val disclosure = buildJsonArray {
            add(JsonPrimitive(random.getRandomSalt(saltSizeNumBits)))
            claimName?.let { add(JsonPrimitive(it)) }
            add(mappedClaimValue)
        }
        val disclosureString = disclosure.toString().encodeToByteString().toBase64Url()
        val hash = Crypto.digest(digestAlg, disclosureString.encodeToByteString()).toBase64Url()
        disclosures.add(disclosure)
        hashes.add(hash)
    }
}

internal fun Random.getRandomSalt(
    saltSizeNumBits: Int,
): String {
    val bytes = ByteArray(saltSizeNumBits/8)
    this.nextBytes(bytes)
    return bytes.toBase64UrlBytes()
}

// From RFC 9901 Section 9.7 and draft-ietf-oauth-sd-jwt-vc Section 3.2.2.2
internal val CLAIMS_THAT_CANNOT_BE_DISCLOSED = setOf(
    "iss",
    "exp",
    "nbf",
    "cnf",
    "aud",
    "vct",
    "vct#integrity",
    "status",
)

private val RESERVED_SD_JWT_STRUCTURAL_KEYS = setOf("_sd", "_sd_alg", "...")

private fun JsonElement.containsMatchingObject(
    depth: Int = 1,
    predicate: (JsonObject) -> Boolean,
): Boolean {
    if (depth > DEFAULT_MAX_JSON_DEPTH) {
        throw IllegalArgumentException(
            "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
        )
    }
    return when (this) {
        is JsonObject -> predicate(this) || values.any { it.containsMatchingObject(depth + 1, predicate) }
        is JsonArray -> any { it.containsMatchingObject(depth + 1, predicate) }
        else -> false
    }
}

private fun JsonElement.containsJsonKey(key: String, depth: Int = 1): Boolean =
    containsMatchingObject(depth) { key in it }

private fun JsonElement.containsSelectiveDisclosure(depth: Int = 1): Boolean =
    containsMatchingObject(depth) { "_sd" in it || (it.size == 1 && "..." in it) }

private fun sdJwtPathComponentMatches(target: JsonElement, pattern: JsonElement): Boolean {
    if (pattern is JsonNull) {
        // null matches all elements of array(s) (non-negative integer indices)
        return target is JsonPrimitive && !target.isString && (target.longOrNull?.let { it >= 0 } == true)
    }
    if (pattern is JsonPrimitive && target is JsonPrimitive) {
        if (pattern.isString != target.isString) {
            return false
        }
        return if (pattern.isString) {
            pattern.content == target.content
        } else {
            val patternIndex = pattern.longOrNull
            val targetIndex = target.longOrNull
            patternIndex != null && targetIndex != null && patternIndex >= 0 && patternIndex == targetIndex
        }
    }
    return false
}

private fun process(
    elem: JsonElement,
    hashToDisclosureString: Map<String, String>,
    path: MutableList<JsonElement>,
    depth: Int = 1,
    seenDigests: MutableSet<String>? = null,
    visitedNodes: IntArray = intArrayOf(0),
    allowUnresolvedDigests: Boolean = true,
    enforceTopLevelClaimRestrictions: Boolean = true,
    insideDisclosure: Boolean = false,
    visitor: (path: JsonArray, value: JsonElement, disclosureString: String?, insideDisclosure: Boolean) -> Unit,
): JsonElement {
    val processedElem = if (elem is JsonObject) {
        processObject(
            obj = elem,
            hashToDisclosureString = hashToDisclosureString,
            path = path,
            depth = depth + 1,
            seenDigests = seenDigests,
            visitedNodes = visitedNodes,
            allowUnresolvedDigests = allowUnresolvedDigests,
            enforceTopLevelClaimRestrictions = enforceTopLevelClaimRestrictions,
            insideDisclosure = insideDisclosure,
            visitor = visitor,
        )
    } else if (elem is JsonArray) {
        processArray(
            array = elem,
            hashToDisclosureString = hashToDisclosureString,
            path = path,
            depth = depth + 1,
            seenDigests = seenDigests,
            visitedNodes = visitedNodes,
            allowUnresolvedDigests = allowUnresolvedDigests,
            enforceTopLevelClaimRestrictions = enforceTopLevelClaimRestrictions,
            insideDisclosure = insideDisclosure,
            visitor = visitor,
        )
    } else {
        elem
    }
    return processedElem
}

private fun processObject(
    obj: JsonObject,
    hashToDisclosureString: Map<String, String>,
    path: MutableList<JsonElement>,
    depth: Int = 1,
    seenDigests: MutableSet<String>? = null,
    visitedNodes: IntArray = intArrayOf(0),
    allowUnresolvedDigests: Boolean = true,
    enforceTopLevelClaimRestrictions: Boolean = true,
    insideDisclosure: Boolean = false,
    visitor: (path: JsonArray, value: JsonElement, disclosureString: String?, insideDisclosure: Boolean) -> Unit,
): JsonObject {
    if (++visitedNodes[0] > SdJwt.MAX_TRAVERSAL_NODES) {
        throw IllegalArgumentException(
            "Maximum SD-JWT traversal node count (${SdJwt.MAX_TRAVERSAL_NODES}) exceeded"
        )
    }
    if (depth > DEFAULT_MAX_JSON_DEPTH) {
        throw IllegalArgumentException(
            "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
        )
    }
    return buildJsonObject {
        val presentClaimNames = mutableSetOf<String>()
        for (claimName in obj.keys) {
            if (claimName == "_sd" || claimName == "_sd_alg") {
                if (claimName == "_sd_alg" && path.isNotEmpty()) {
                    throw IllegalArgumentException("'_sd_alg' is only allowed at the top level")
                }
            } else {
                presentClaimNames.add(claimName)
                val claimValue = obj[claimName]!!
                path.add(JsonPrimitive(claimName))
                try {
                    visitor(JsonArray(path.toList()), claimValue, null, insideDisclosure)
                    put(
                        claimName,
                        process(
                            elem = claimValue,
                            hashToDisclosureString = hashToDisclosureString,
                            path = path,
                            depth = depth,
                            seenDigests = seenDigests,
                            visitedNodes = visitedNodes,
                            allowUnresolvedDigests = allowUnresolvedDigests,
                            enforceTopLevelClaimRestrictions = enforceTopLevelClaimRestrictions,
                            insideDisclosure = insideDisclosure,
                            visitor = visitor,
                        )
                    )
                } finally {
                    path.removeAt(path.lastIndex)
                }
            }
        }

        val embeddedDigests = mutableListOf<String>()
        val _sd = obj["_sd"]
        if (_sd != null) {
            if (enforceTopLevelClaimRestrictions && path.isNotEmpty()) {
                val rootClaimName = (path[0] as? JsonPrimitive)?.takeIf { it.isString }?.content
                if (rootClaimName in CLAIMS_THAT_CANNOT_BE_DISCLOSED) {
                    throw IllegalArgumentException(
                        "Reserved claim '$rootClaimName' cannot contain selectively disclosable claims"
                    )
                }
            }
            val sdArray = _sd as? JsonArray
                ?: throw IllegalArgumentException("'_sd' must be a JSON array")
            for (digestElem in sdArray) {
                val digestPrimitive = digestElem as? JsonPrimitive
                if (digestPrimitive == null || !digestPrimitive.isString) {
                    throw IllegalArgumentException("Digest in '_sd' must be a string")
                }
                val digest = digestPrimitive.content
                if (seenDigests != null && !seenDigests.add(digest)) {
                    throw IllegalArgumentException("Duplicate digest '$digest' in SD-JWT")
                }
                embeddedDigests.add(digest)
            }
        }
        for (ed in embeddedDigests) {
            val disclosureString = hashToDisclosureString[ed]
            if (disclosureString == null) {
                if (!allowUnresolvedDigests) {
                    throw IllegalArgumentException("Digest '$ed' has no matching disclosure")
                }
            } else {
                val disclosure = Json.decodeFromStringBounded(
                    JsonArray.serializer(),
                    disclosureString.fromBase64Url().decodeToString()
                ).jsonArray
                if (disclosure.size != 3) {
                    throw IllegalArgumentException(
                        "Object property disclosure must have 3 elements, got ${disclosure.size}"
                    )
                }
                val saltPrimitive = disclosure[0] as? JsonPrimitive
                if (saltPrimitive == null || !saltPrimitive.isString) {
                    throw IllegalArgumentException("Disclosure salt must be a string")
                }
                val claimNamePrimitive = disclosure[1] as? JsonPrimitive
                if (claimNamePrimitive == null || !claimNamePrimitive.isString) {
                    throw IllegalArgumentException("Disclosure claim name must be a string")
                }
                val claimName = claimNamePrimitive.content
                val claimValue = disclosure[2]
                if (claimName == "_sd" || claimName == "..." || claimName == "_sd_alg") {
                    throw IllegalArgumentException("Illegal disclosure claim name")
                }
                if (enforceTopLevelClaimRestrictions &&
                    path.isEmpty() &&
                    claimName in CLAIMS_THAT_CANNOT_BE_DISCLOSED
                ) {
                    throw IllegalArgumentException("Claim '$claimName' cannot be selectively disclosed")
                }
                if (!presentClaimNames.add(claimName)) {
                    throw IllegalArgumentException("Claim $claimName already exists")
                }
                path.add(JsonPrimitive(claimName))
                try {
                    visitor(JsonArray(path.toList()), claimValue, disclosureString, true)
                    put(
                        claimName,
                        process(
                            elem = claimValue,
                            hashToDisclosureString = hashToDisclosureString,
                            path = path,
                            depth = depth,
                            seenDigests = seenDigests,
                            visitedNodes = visitedNodes,
                            allowUnresolvedDigests = allowUnresolvedDigests,
                            enforceTopLevelClaimRestrictions = enforceTopLevelClaimRestrictions,
                            insideDisclosure = true,
                            visitor = visitor,
                        )
                    )
                } finally {
                    path.removeAt(path.lastIndex)
                }
            }
        }
    }
}

private fun processArray(
    array: JsonArray,
    hashToDisclosureString: Map<String, String>,
    path: MutableList<JsonElement>,
    depth: Int = 1,
    seenDigests: MutableSet<String>? = null,
    visitedNodes: IntArray = intArrayOf(0),
    allowUnresolvedDigests: Boolean = true,
    enforceTopLevelClaimRestrictions: Boolean = true,
    insideDisclosure: Boolean = false,
    visitor: (path: JsonArray, value: JsonElement, disclosureString: String?, insideDisclosure: Boolean) -> Unit,
): JsonArray {
    if (++visitedNodes[0] > SdJwt.MAX_TRAVERSAL_NODES) {
        throw IllegalArgumentException(
            "Maximum SD-JWT traversal node count (${SdJwt.MAX_TRAVERSAL_NODES}) exceeded"
        )
    }
    if (depth > DEFAULT_MAX_JSON_DEPTH) {
        throw IllegalArgumentException(
            "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
        )
    }
    return buildJsonArray {
        for (n in IntRange(0, array.size - 1)) {
            var claimValue = array[n]
            if (claimValue is JsonObject && claimValue.keys.size == 1 && claimValue.keys.first() == "...") {
                if (enforceTopLevelClaimRestrictions && path.isNotEmpty()) {
                    val rootClaimName = (path[0] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    if (rootClaimName in CLAIMS_THAT_CANNOT_BE_DISCLOSED) {
                        throw IllegalArgumentException(
                            "Reserved claim '$rootClaimName' cannot contain selectively disclosable elements"
                        )
                    }
                }
                val digestPrimitive = claimValue["..."] as? JsonPrimitive
                if (digestPrimitive == null || !digestPrimitive.isString) {
                    throw IllegalArgumentException("Digest in '...' must be a string")
                }
                val digest = digestPrimitive.content
                if (seenDigests != null && !seenDigests.add(digest)) {
                    throw IllegalArgumentException("Duplicate digest '$digest' in SD-JWT")
                }
                val disclosureString = hashToDisclosureString[digest]
                if (disclosureString == null) {
                    if (!allowUnresolvedDigests) {
                        throw IllegalArgumentException("Digest '$digest' has no matching disclosure")
                    }
                } else {
                    val disclosure = Json.decodeFromStringBounded(
                        JsonArray.serializer(),
                        disclosureString.fromBase64Url().decodeToString()
                    ).jsonArray
                    if (disclosure.size != 2) {
                        throw IllegalArgumentException(
                            "Array element disclosure must have 2 elements, got ${disclosure.size}"
                        )
                    }
                    val saltPrimitive = disclosure[0] as? JsonPrimitive
                    if (saltPrimitive == null || !saltPrimitive.isString) {
                        throw IllegalArgumentException("Disclosure salt must be a string")
                    }
                    claimValue = disclosure[1]
                    path.add(JsonPrimitive(n))
                    try {
                        visitor(JsonArray(path.toList()), claimValue, disclosureString, true)
                        add(
                            process(
                                elem = claimValue,
                                hashToDisclosureString = hashToDisclosureString,
                                path = path,
                                depth = depth,
                                seenDigests = seenDigests,
                                visitedNodes = visitedNodes,
                                allowUnresolvedDigests = allowUnresolvedDigests,
                                enforceTopLevelClaimRestrictions = enforceTopLevelClaimRestrictions,
                                insideDisclosure = true,
                                visitor = visitor,
                            )
                        )
                    } finally {
                        path.removeAt(path.lastIndex)
                    }
                }
            } else {
                path.add(JsonPrimitive(n))
                try {
                    visitor(JsonArray(path.toList()), claimValue, null, insideDisclosure)
                    add(
                        process(
                            elem = claimValue,
                            hashToDisclosureString = hashToDisclosureString,
                            path = path,
                            depth = depth,
                            seenDigests = seenDigests,
                            visitedNodes = visitedNodes,
                            allowUnresolvedDigests = allowUnresolvedDigests,
                            enforceTopLevelClaimRestrictions = enforceTopLevelClaimRestrictions,
                            insideDisclosure = insideDisclosure,
                            visitor = visitor,
                        )
                    )
                } finally {
                    path.removeAt(path.lastIndex)
                }
            }
        }
    }
}

private fun collectChildDisclosureHashes(
    element: JsonElement,
    parentDisclosureString: String,
    disclosureHashIncludedInDisclosureString: MutableMap<String, String>,
    depth: Int,
    visitedNodes: IntArray = intArrayOf(0),
) {
    when (element) {
        is JsonObject -> {
            if (++visitedNodes[0] > SdJwt.MAX_TRAVERSAL_NODES) {
                throw IllegalArgumentException(
                    "Maximum SD-JWT traversal node count (${SdJwt.MAX_TRAVERSAL_NODES}) exceeded"
                )
            }
            if (depth > DEFAULT_MAX_JSON_DEPTH) {
                throw IllegalArgumentException(
                    "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
                )
            }
            if (element.size == 1 && element.containsKey("...")) {
                val digest = element["..."]
                if (digest is JsonPrimitive && digest.isString) {
                    disclosureHashIncludedInDisclosureString[digest.content] = parentDisclosureString
                }
            } else {
                val sd = element["_sd"]
                if (sd is JsonArray) {
                    for (digest in sd) {
                        if (digest is JsonPrimitive && digest.isString) {
                            disclosureHashIncludedInDisclosureString[digest.content] = parentDisclosureString
                        }
                    }
                }
                for ((key, value) in element) {
                    if (key != "_sd" && key != "_sd_alg") {
                        collectChildDisclosureHashes(
                            element = value,
                            parentDisclosureString = parentDisclosureString,
                            disclosureHashIncludedInDisclosureString = disclosureHashIncludedInDisclosureString,
                            depth = depth + 1,
                            visitedNodes = visitedNodes,
                        )
                    }
                }
            }
        }
        is JsonArray -> {
            if (++visitedNodes[0] > SdJwt.MAX_TRAVERSAL_NODES) {
                throw IllegalArgumentException(
                    "Maximum SD-JWT traversal node count (${SdJwt.MAX_TRAVERSAL_NODES}) exceeded"
                )
            }
            if (depth > DEFAULT_MAX_JSON_DEPTH) {
                throw IllegalArgumentException(
                    "Maximum SD-JWT nesting depth ($DEFAULT_MAX_JSON_DEPTH) exceeded"
                )
            }
            for (item in element) {
                collectChildDisclosureHashes(
                    element = item,
                    parentDisclosureString = parentDisclosureString,
                    disclosureHashIncludedInDisclosureString = disclosureHashIncludedInDisclosureString,
                    depth = depth + 1,
                    visitedNodes = visitedNodes,
                )
            }
        }
        else -> {}
    }
}

private val ALLOWED_SD_JWT_VC_TYPES = setOf(
    "dc+sd-jwt",
    "vc+sd-jwt",
    "application/dc+sd-jwt",
    "application/vc+sd-jwt",
)

/**
 * Validates the SD-JWT VC issuer JWT `typ` header and `x5c` certificate chain at [atTime].
 *
 * Enforces an SD-JWT VC `typ` header (`dc+sd-jwt`, `vc+sd-jwt`, `application/dc+sd-jwt`,
 * or `application/vc+sd-jwt`), validates `x5c` certificate structure, signatures, chain
 * constraints, and validity at [atTime], and ensures that when the leaf certificate specifies
 * `keyUsage` it includes [X509KeyUsage.DIGITAL_SIGNATURE].
 *
 * Callers remain responsible for trust-anchor verification (e.g., via `TrustManagerInterface`),
 * certificate/credential revocation checks, and profile-specific `iss`/SAN/`vct` policies.
 */
internal suspend fun validateSdJwtVcHeaderAndCertChain(
    sdJwt: SdJwt,
    atTime: Instant,
): X509CertChain {
    val typPrim = sdJwt.jwtHeader["typ"] as? JsonPrimitive
    val typ = typPrim?.takeIf { it.isString }?.content?.lowercase()
    if (typ == null || typ !in ALLOWED_SD_JWT_VC_TYPES) {
        throw IllegalStateException(
            "Invalid or missing SD-JWT VC 'typ' header '${sdJwt.jwtHeader["typ"]}'"
        )
    }
    val issuerCertChain = sdJwt.x5c
        ?: throw IllegalStateException("Issuer-signed key not in `x5c` in header")
    val issuerLeafCert = issuerCertChain.certificates.firstOrNull()
        ?: throw IllegalStateException("Empty `x5c` certificate chain in SD-JWT header")
    try {
        issuerCertChain.validate(validateAt = atTime)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        throw IllegalStateException("Issuer certificate chain validation failed: ${e.message}", e)
    }
    if (issuerLeafCert.keyUsage.isNotEmpty() &&
        X509KeyUsage.DIGITAL_SIGNATURE !in issuerLeafCert.keyUsage
    ) {
        throw IllegalStateException(
            "Issuer leaf certificate keyUsage does not include DIGITAL_SIGNATURE"
        )
    }
    return issuerCertChain
}

