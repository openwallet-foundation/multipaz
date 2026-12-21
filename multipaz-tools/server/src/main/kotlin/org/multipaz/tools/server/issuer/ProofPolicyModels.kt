package org.multipaz.tools.server.issuer

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.device.AndroidKeystoreSecurityLevel
import org.multipaz.issuer.openid4vci.ProofPolicy

/**
 * Allowlisted OpenID4VCI `proof_signing_alg_values_supported` identifiers in canonical order.
 */
internal val ALLOWED_PROOF_SIGNING_ALGORITHMS: List<String> = listOf(
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
    "RS256",
    "PS256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
)

/**
 * Allowlisted OpenID4VCI Appendix D.2 `iso_18045_*` attack potential resistance levels in canonical order.
 */
internal val ALLOWED_ATTACK_POTENTIAL_LEVELS: List<String> = listOf(
    "iso_18045_high",
    "iso_18045_moderate",
    "iso_18045_enhanced-basic",
    "iso_18045_basic",
)

/**
 * Allowlisted Android Keystore / KeyMint security level metadata values.
 */
internal val ALLOWED_KEY_MINT_LEVELS: List<String> = listOf(
    "Software",
    "TrustedEnvironment",
    "StrongBox",
)

/**
 * Wire DTO for per-issuance OpenID4VCI proof and key-attestation policy configuration.
 */
@Serializable
data class ProofPolicyDto(
    val keyless: Boolean = false,
    @SerialName("accept_jwt") val acceptJwt: Boolean = false,
    @SerialName("accept_attestation") val acceptAttestation: Boolean = true,
    @SerialName("accept_android_keystore_attestation") val acceptAndroidKeystoreAttestation: Boolean = true,
    @SerialName("android_key_mint_security_level") val androidKeyMintSecurityLevel: String = "TrustedEnvironment",
    @SerialName("android_require_gms_attestation") val androidRequireGmsAttestation: Boolean = true,
    @SerialName("android_require_verified_boot_green") val androidRequireVerifiedBootGreen: Boolean = true,
    @SerialName("key_attestation_key_storage") val keyAttestationKeyStorage: List<String> = emptyList(),
    @SerialName("key_attestation_user_authentication") val keyAttestationUserAuthentication: List<String> = emptyList(),
    @SerialName("proof_signing_algorithms") val proofSigningAlgorithms: List<String> = ALLOWED_PROOF_SIGNING_ALGORITHMS,
) {
    companion object {
        fun defaultFor(keyless: Boolean): ProofPolicyDto = if (keyless) {
            ProofPolicyDto(
                keyless = true,
                acceptJwt = false,
                acceptAttestation = false,
                acceptAndroidKeystoreAttestation = false,
                androidKeyMintSecurityLevel = "TrustedEnvironment",
                androidRequireGmsAttestation = true,
                androidRequireVerifiedBootGreen = true,
                keyAttestationKeyStorage = emptyList(),
                keyAttestationUserAuthentication = emptyList(),
                proofSigningAlgorithms = emptyList(),
            )
        } else {
            ProofPolicyDto()
        }
    }
}

/**
 * Validated, normalized OpenID4VCI proof and key-attestation policy used server-side during
 * metadata generation, PAR/token/credential validation, and minting.
 */
data class ResolvedProofPolicy(
    val keyless: Boolean,
    val acceptJwt: Boolean,
    val acceptAttestation: Boolean,
    val acceptAndroidKeystoreAttestation: Boolean,
    val androidKeyMintSecurityLevel: AndroidKeystoreSecurityLevel,
    val androidRequireGmsAttestation: Boolean,
    val androidRequireVerifiedBootGreen: Boolean,
    val keyAttestationKeyStorage: List<String>,
    val keyAttestationUserAuthentication: List<String>,
    val proofSigningAlgorithms: List<String>,
) {
    /**
     * Returns the ordered list of OpenID4VCI proof type identifiers enabled by this policy.
     */
    fun enabledProofTypes(): List<String> = if (keyless) {
        emptyList()
    } else {
        buildList {
            if (acceptJwt) add("jwt")
            if (acceptAttestation) add("attestation")
            if (acceptAndroidKeystoreAttestation) add("android_keystore_attestation")
        }
    }

    /**
     * Converts this validated policy back to its canonical [ProofPolicyDto] representation.
     */
    fun toDto(): ProofPolicyDto = ProofPolicyDto(
        keyless = keyless,
        acceptJwt = acceptJwt,
        acceptAttestation = acceptAttestation,
        acceptAndroidKeystoreAttestation = acceptAndroidKeystoreAttestation,
        androidKeyMintSecurityLevel = androidKeyMintSecurityLevel.toWireName(),
        androidRequireGmsAttestation = androidRequireGmsAttestation,
        androidRequireVerifiedBootGreen = androidRequireVerifiedBootGreen,
        keyAttestationKeyStorage = keyAttestationKeyStorage,
        keyAttestationUserAuthentication = keyAttestationUserAuthentication,
        proofSigningAlgorithms = proofSigningAlgorithms,
    )

    /**
     * Encodes this policy as a canonical URL-safe profile slug for `/issuer/p/{profile}`.
     */
    fun toCanonicalSlug(): String = ProofPolicyCodec.encode(this)

    /**
     * Converts this policy to the `:multipaz-issuer` [ProofPolicy] representation.
     */
    fun toLibraryPolicy(): ProofPolicy = ProofPolicy(
        keyless = keyless,
        acceptJwt = acceptJwt,
        acceptAttestation = acceptAttestation,
        acceptAndroidKeystoreAttestation = acceptAndroidKeystoreAttestation,
        androidKeyMintSecurityLevel = androidKeyMintSecurityLevel,
        androidRequireGmsAttestation = androidRequireGmsAttestation,
        androidRequireVerifiedBootGreen = androidRequireVerifiedBootGreen,
        keyAttestationKeyStorage = keyAttestationKeyStorage,
        keyAttestationUserAuthentication = keyAttestationUserAuthentication,
        proofSigningAlgorithms = proofSigningAlgorithms,
    )

    /**
     * Returns `true` when this policy equals the default policy for [defaultKeyless].
     */
    fun isDefaultFor(defaultKeyless: Boolean): Boolean =
        this == defaultResolvedFor(defaultKeyless)

    companion object {
        fun keylessPolicy(): ResolvedProofPolicy = ResolvedProofPolicy(
            keyless = true,
            acceptJwt = false,
            acceptAttestation = false,
            acceptAndroidKeystoreAttestation = false,
            androidKeyMintSecurityLevel = AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT,
            androidRequireGmsAttestation = true,
            androidRequireVerifiedBootGreen = true,
            keyAttestationKeyStorage = emptyList(),
            keyAttestationUserAuthentication = emptyList(),
            proofSigningAlgorithms = emptyList(),
        )

        fun defaultKeyBound(): ResolvedProofPolicy = ResolvedProofPolicy(
            keyless = false,
            acceptJwt = false,
            acceptAttestation = true,
            acceptAndroidKeystoreAttestation = true,
            androidKeyMintSecurityLevel = AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT,
            androidRequireGmsAttestation = true,
            androidRequireVerifiedBootGreen = true,
            keyAttestationKeyStorage = emptyList(),
            keyAttestationUserAuthentication = emptyList(),
            proofSigningAlgorithms = ALLOWED_PROOF_SIGNING_ALGORITHMS,
        )

        fun defaultResolvedFor(defaultKeyless: Boolean): ResolvedProofPolicy =
            if (defaultKeyless) keylessPolicy() else defaultKeyBound()
    }
}

internal fun ProofPolicy.toResolvedProofPolicy(): ResolvedProofPolicy = ResolvedProofPolicy(
    keyless = keyless,
    acceptJwt = acceptJwt,
    acceptAttestation = acceptAttestation,
    acceptAndroidKeystoreAttestation = acceptAndroidKeystoreAttestation,
    androidKeyMintSecurityLevel = androidKeyMintSecurityLevel,
    androidRequireGmsAttestation = androidRequireGmsAttestation,
    androidRequireVerifiedBootGreen = androidRequireVerifiedBootGreen,
    keyAttestationKeyStorage = keyAttestationKeyStorage,
    keyAttestationUserAuthentication = keyAttestationUserAuthentication,
    proofSigningAlgorithms = proofSigningAlgorithms,
)

internal fun AndroidKeystoreSecurityLevel.toWireName(): String = when (this) {
    AndroidKeystoreSecurityLevel.SOFTWARE -> "Software"
    AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT -> "TrustedEnvironment"
    AndroidKeystoreSecurityLevel.STRONG_BOX -> "StrongBox"
}

private fun parseKeyMintSecurityLevel(raw: String): AndroidKeystoreSecurityLevel = when (raw.trim()) {
    "Software" -> AndroidKeystoreSecurityLevel.SOFTWARE
    "TrustedEnvironment" -> AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
    "StrongBox" -> AndroidKeystoreSecurityLevel.STRONG_BOX
    else -> throw IllegalArgumentException(
        "Unsupported android_key_mint_security_level '$raw' (expected one of $ALLOWED_KEY_MINT_LEVELS)"
    )
}

private fun validateAttackPotentialLevels(levels: List<String>, fieldName: String): List<String> {
    val allowedSet = ALLOWED_ATTACK_POTENTIAL_LEVELS.toSet()
    val seen = mutableSetOf<String>()
    for (raw in levels) {
        val trimmed = raw.trim()
        require(trimmed in allowedSet) {
            "Unsupported value '$raw' in $fieldName (expected one of $ALLOWED_ATTACK_POTENTIAL_LEVELS)"
        }
        seen.add(trimmed)
    }
    return ALLOWED_ATTACK_POTENTIAL_LEVELS.filter { it in seen }
}

private fun validateProofSigningAlgorithms(algs: List<String>): List<String> {
    require(algs.isNotEmpty()) {
        "At least one proof signing algorithm must be selected for key-bound credentials"
    }
    val allowedSet = ALLOWED_PROOF_SIGNING_ALGORITHMS.toSet()
    val seen = mutableSetOf<String>()
    for (raw in algs) {
        val trimmed = raw.trim()
        require(trimmed in allowedSet) {
            "Unsupported proof_signing_algorithms entry '$raw'"
        }
        seen.add(trimmed)
    }
    return ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in seen }
}

/**
 * Validates and normalizes a submitted [ProofPolicyDto] for a credential configuration with
 * [supportsKeyless] and [defaultKeyless].
 *
 * When [submitted] is `null`, returns the canonical default policy for [defaultKeyless].
 *
 * @throws IllegalArgumentException if any field violates policy constraints.
 */
fun validateAndResolveProofPolicy(
    supportsKeyless: Boolean,
    defaultKeyless: Boolean,
    submitted: ProofPolicyDto?,
): ResolvedProofPolicy {
    val effective = submitted ?: return ResolvedProofPolicy.defaultResolvedFor(defaultKeyless)
    if (effective.keyless) {
        require(supportsKeyless) {
            "Keyless mode is not supported for this credential configuration"
        }
        return ResolvedProofPolicy.keylessPolicy()
    }
    require(effective.acceptJwt || effective.acceptAttestation || effective.acceptAndroidKeystoreAttestation) {
        "At least one proof type (jwt, attestation, or android_keystore_attestation) must be enabled"
    }
    val algs = validateProofSigningAlgorithms(effective.proofSigningAlgorithms)
    val keyMintLevel: AndroidKeystoreSecurityLevel
    val requireGms: Boolean
    val requireVerifiedBoot: Boolean
    if (effective.acceptAndroidKeystoreAttestation) {
        keyMintLevel = parseKeyMintSecurityLevel(effective.androidKeyMintSecurityLevel)
        requireGms = effective.androidRequireGmsAttestation
        requireVerifiedBoot = effective.androidRequireVerifiedBootGreen
    } else {
        keyMintLevel = AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
        requireGms = true
        requireVerifiedBoot = true
    }
    val keyStorage: List<String>
    val userAuth: List<String>
    if (effective.acceptAttestation) {
        keyStorage = validateAttackPotentialLevels(effective.keyAttestationKeyStorage, "key_attestation_key_storage")
        userAuth = validateAttackPotentialLevels(
            effective.keyAttestationUserAuthentication,
            "key_attestation_user_authentication",
        )
    } else {
        keyStorage = emptyList()
        userAuth = emptyList()
    }
    return ResolvedProofPolicy(
        keyless = false,
        acceptJwt = effective.acceptJwt,
        acceptAttestation = effective.acceptAttestation,
        acceptAndroidKeystoreAttestation = effective.acceptAndroidKeystoreAttestation,
        androidKeyMintSecurityLevel = keyMintLevel,
        androidRequireGmsAttestation = requireGms,
        androidRequireVerifiedBootGreen = requireVerifiedBoot,
        keyAttestationKeyStorage = keyStorage,
        keyAttestationUserAuthentication = userAuth,
        proofSigningAlgorithms = algs,
    )
}

/**
 * Canonical, lossless URL-path codec for `/issuer/p/{profile}` proof policy slugs.
 *
 * Format:
 * - Keyless: `keyless`
 * - Key-bound: `.`-separated segments in fixed order:
 *   1. `t-<enabled types from [jwt, att, and] joined by _>`
 *   2. If Android Keystore enabled: `l-<sw|tee|sb>`, optional `nogms`, optional `novb`
 *   3. If Key Attestation enabled: optional `ks-<tokens from [high, mod, eb, basic] joined by _>`,
 *      optional `ua-<tokens from [high, mod, eb, basic] joined by _>`
 *   4. If algorithms != all allowlisted: `a-<canonical algs joined by _>`
 */
object ProofPolicyCodec {
    private const val MAX_SLUG_LENGTH = 200
    private val SLUG_REGEX = Regex("^[a-zA-Z0-9._-]+$")

    private val levelToToken = mapOf(
        "iso_18045_high" to "high",
        "iso_18045_moderate" to "mod",
        "iso_18045_enhanced-basic" to "eb",
        "iso_18045_basic" to "basic",
    )
    private val tokenToLevel = levelToToken.entries.associate { (k, v) -> v to k }

    /**
     * Encodes [policy] into its canonical slug representation.
     */
    fun encode(policy: ResolvedProofPolicy): String {
        if (policy.keyless) return "keyless"
        val segments = mutableListOf<String>()
        val types = buildList {
            if (policy.acceptJwt) add("jwt")
            if (policy.acceptAttestation) add("att")
            if (policy.acceptAndroidKeystoreAttestation) add("and")
        }
        require(types.isNotEmpty()) { "At least one proof type must be enabled" }
        segments.add("t-${types.joinToString("_")}")
        if (policy.acceptAndroidKeystoreAttestation) {
            val levelTok = when (policy.androidKeyMintSecurityLevel) {
                AndroidKeystoreSecurityLevel.SOFTWARE -> "sw"
                AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT -> "tee"
                AndroidKeystoreSecurityLevel.STRONG_BOX -> "sb"
            }
            segments.add("l-$levelTok")
            if (!policy.androidRequireGmsAttestation) {
                segments.add("nogms")
            }
            if (!policy.androidRequireVerifiedBootGreen) {
                segments.add("novb")
            }
        }
        if (policy.acceptAttestation) {
            if (policy.keyAttestationKeyStorage.isNotEmpty()) {
                val ordered = ALLOWED_ATTACK_POTENTIAL_LEVELS
                    .filter { it in policy.keyAttestationKeyStorage }
                    .map { levelToToken.getValue(it) }
                segments.add("ks-${ordered.joinToString("_")}")
            }
            if (policy.keyAttestationUserAuthentication.isNotEmpty()) {
                val ordered = ALLOWED_ATTACK_POTENTIAL_LEVELS
                    .filter { it in policy.keyAttestationUserAuthentication }
                    .map { levelToToken.getValue(it) }
                segments.add("ua-${ordered.joinToString("_")}")
            }
        }
        val orderedAlgs = ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in policy.proofSigningAlgorithms }
        require(orderedAlgs.isNotEmpty()) { "At least one proof signing algorithm must be enabled" }
        if (orderedAlgs != ALLOWED_PROOF_SIGNING_ALGORITHMS) {
            segments.add("a-${orderedAlgs.joinToString("_")}")
        }
        return segments.joinToString(".")
    }

    /**
     * Decodes [slug] into a canonical [ResolvedProofPolicy], rejecting malformed, unknown,
     * duplicate, out-of-context, or non-canonical encodings.
     *
     * @throws IllegalArgumentException if [slug] is invalid or non-canonical.
     */
    fun decode(slug: String): ResolvedProofPolicy {
        require(slug.length in 1..MAX_SLUG_LENGTH) {
            "Proof profile slug length must be between 1 and $MAX_SLUG_LENGTH"
        }
        require(SLUG_REGEX.matches(slug)) {
            "Proof profile slug contains invalid characters"
        }
        if (slug == "keyless") {
            return ResolvedProofPolicy.keylessPolicy()
        }
        val parts = slug.split('.')
        var acceptJwt: Boolean? = null
        var acceptAtt: Boolean? = null
        var acceptAnd: Boolean? = null
        var seenTypes = false
        var keyMintLevel: AndroidKeystoreSecurityLevel? = null
        var noGms = false
        var noVb = false
        var keyStorage: List<String>? = null
        var userAuth: List<String>? = null
        var algs: List<String>? = null

        for (seg in parts) {
            require(seg.isNotEmpty()) { "Proof profile slug contains an empty segment" }
            when {
                seg.startsWith("t-") -> {
                    require(!seenTypes) { "Duplicate proof types segment in slug" }
                    seenTypes = true
                    val tokens = seg.removePrefix("t-").split('_')
                    require(tokens.isNotEmpty() && tokens.all { it.isNotEmpty() }) {
                        "Invalid proof types segment '$seg'"
                    }
                    val seen = mutableSetOf<String>()
                    for (tok in tokens) {
                        require(tok in setOf("jwt", "att", "and")) {
                            "Unknown proof type token '$tok'"
                        }
                        require(seen.add(tok)) {
                            "Duplicate proof type token '$tok'"
                        }
                    }
                    acceptJwt = "jwt" in seen
                    acceptAtt = "att" in seen
                    acceptAnd = "and" in seen
                }
                seg.startsWith("l-") -> {
                    require(keyMintLevel == null) { "Duplicate security level segment in slug" }
                    keyMintLevel = when (seg.removePrefix("l-")) {
                        "sw" -> AndroidKeystoreSecurityLevel.SOFTWARE
                        "tee" -> AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
                        "sb" -> AndroidKeystoreSecurityLevel.STRONG_BOX
                        else -> throw IllegalArgumentException("Unknown security level segment '$seg'")
                    }
                }
                seg == "nogms" -> {
                    require(!noGms) { "Duplicate 'nogms' segment in slug" }
                    noGms = true
                }
                seg == "novb" -> {
                    require(!noVb) { "Duplicate 'novb' segment in slug" }
                    noVb = true
                }
                seg.startsWith("ks-") -> {
                    require(keyStorage == null) { "Duplicate 'ks-' segment in slug" }
                    keyStorage = decodeAttackPotentialTokens(seg.removePrefix("ks-"), "ks-")
                }
                seg.startsWith("ua-") -> {
                    require(userAuth == null) { "Duplicate 'ua-' segment in slug" }
                    userAuth = decodeAttackPotentialTokens(seg.removePrefix("ua-"), "ua-")
                }
                seg.startsWith("a-") -> {
                    require(algs == null) { "Duplicate 'a-' segment in slug" }
                    val tokens = seg.removePrefix("a-").split('_')
                    require(tokens.isNotEmpty() && tokens.all { it.isNotEmpty() }) {
                        "Invalid algorithms segment '$seg'"
                    }
                    val allowedSet = ALLOWED_PROOF_SIGNING_ALGORITHMS.toSet()
                    val seen = mutableSetOf<String>()
                    for (tok in tokens) {
                        require(tok in allowedSet) { "Unknown algorithm token '$tok'" }
                        require(seen.add(tok)) { "Duplicate algorithm token '$tok'" }
                    }
                    algs = ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in seen }
                }
                else -> throw IllegalArgumentException("Unknown proof profile segment '$seg'")
            }
        }

        require(seenTypes) { "Proof profile slug missing required 't-' segment" }
        val resolvedAnd = acceptAnd == true
        val resolvedAtt = acceptAtt == true
        val resolvedJwt = acceptJwt == true
        if (!resolvedAnd) {
            require(keyMintLevel == null && !noGms && !noVb) {
                "Android Keystore options cannot appear when 'and' proof type is disabled"
            }
        }
        if (!resolvedAtt) {
            require(keyStorage == null && userAuth == null) {
                "Key attestation resistance options cannot appear when 'att' proof type is disabled"
            }
        }
        val parsed = ResolvedProofPolicy(
            keyless = false,
            acceptJwt = resolvedJwt,
            acceptAttestation = resolvedAtt,
            acceptAndroidKeystoreAttestation = resolvedAnd,
            androidKeyMintSecurityLevel = keyMintLevel ?: AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT,
            androidRequireGmsAttestation = !noGms,
            androidRequireVerifiedBootGreen = !noVb,
            keyAttestationKeyStorage = keyStorage ?: emptyList(),
            keyAttestationUserAuthentication = userAuth ?: emptyList(),
            proofSigningAlgorithms = algs ?: ALLOWED_PROOF_SIGNING_ALGORITHMS,
        )
        val canonical = encode(parsed)
        require(canonical == slug) {
            "Non-canonical proof profile slug '$slug' (canonical form is '$canonical')"
        }
        return parsed
    }

    private fun decodeAttackPotentialTokens(raw: String, prefix: String): List<String> {
        val tokens = raw.split('_')
        require(tokens.isNotEmpty() && tokens.all { it.isNotEmpty() }) {
            "Invalid '$prefix' segment '$prefix$raw'"
        }
        val seenLevels = mutableSetOf<String>()
        for (tok in tokens) {
            val level = tokenToLevel[tok]
                ?: throw IllegalArgumentException("Unknown attack potential token '$tok' in '$prefix$raw'")
            require(seenLevels.add(level)) {
                "Duplicate attack potential token '$tok' in '$prefix$raw'"
            }
        }
        return ALLOWED_ATTACK_POTENTIAL_LEVELS.filter { it in seenLevels }
    }
}

/**
 * Returns `true` if [publicKey] is compatible with at least one algorithm identifier in
 * [allowedAlgs].
 */
internal fun isLeafKeyAllowedByProofAlgorithms(
    publicKey: PublicKey,
    allowedAlgs: Collection<String>,
): Boolean = when (publicKey) {
    is EcPublicKey -> when (publicKey.curve) {
        EcCurve.P256 -> "ES256" in allowedAlgs
        EcCurve.P384 -> "ES384" in allowedAlgs
        EcCurve.P521 -> "ES512" in allowedAlgs
        EcCurve.ED25519, EcCurve.ED448 -> "EdDSA" in allowedAlgs
        else -> false
    }
    is RsaPublicKey -> "RS256" in allowedAlgs || "PS256" in allowedAlgs
    is MlDsaPublicKey -> when (publicKey.algorithm) {
        Algorithm.ML_DSA_44 -> "ML-DSA-44" in allowedAlgs
        Algorithm.ML_DSA_65 -> "ML-DSA-65" in allowedAlgs
        Algorithm.ML_DSA_87 -> "ML-DSA-87" in allowedAlgs
        else -> false
    }
    else -> false
}
