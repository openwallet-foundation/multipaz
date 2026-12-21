package org.multipaz.issuer.openid4vci

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.device.AndroidKeystoreSecurityLevel

/**
 * Validated OpenID4VCI proof and key-attestation policy governing credential metadata and proof
 * verification on `/credential`.
 *
 * By default, key-bound issuance accepts `attestation` (OpenID4VCI Appendix D.2) and
 * `android_keystore_attestation`, while leaving plain unattested `jwt` proofs disabled.
 *
 * @property keyless If `true`, credentials are issued without cryptographic key binding or proofs.
 * @property acceptJwt Whether plain `openid4vci-proof+jwt` proofs are accepted.
 * @property acceptAttestation Whether OpenID4VCI Appendix D.2 `key-attestation+jwt` proofs are accepted.
 * @property acceptAndroidKeystoreAttestation Whether `android_keystore_attestation` X.509 chains are accepted.
 * @property androidKeyMintSecurityLevel Minimum required Android KeyMint security level.
 * @property androidRequireGmsAttestation Whether Android Key Attestation must chain to Google's attestation root.
 * @property androidRequireVerifiedBootGreen Whether Android Verified Boot must report `Verified` (green).
 * @property keyAttestationKeyStorage Optional allowlist of `iso_18045_*` values required in `key_storage`.
 * @property keyAttestationUserAuthentication Optional allowlist of `iso_18045_*` values required in `user_authentication`.
 * @property proofSigningAlgorithms Allowlisted JOSE proof signing algorithm names for key-bound issuance.
 */
@Serializable
data class ProofPolicy(
    val keyless: Boolean = false,
    @SerialName("accept_jwt") val acceptJwt: Boolean = false,
    @SerialName("accept_attestation") val acceptAttestation: Boolean = true,
    @SerialName("accept_android_keystore_attestation") val acceptAndroidKeystoreAttestation: Boolean = true,
    @SerialName("android_key_mint_security_level")
    val androidKeyMintSecurityLevel: AndroidKeystoreSecurityLevel = AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT,
    @SerialName("android_require_gms_attestation") val androidRequireGmsAttestation: Boolean = true,
    @SerialName("android_require_verified_boot_green") val androidRequireVerifiedBootGreen: Boolean = true,
    @SerialName("key_attestation_key_storage") val keyAttestationKeyStorage: List<String> = emptyList(),
    @SerialName("key_attestation_user_authentication") val keyAttestationUserAuthentication: List<String> = emptyList(),
    @SerialName("proof_signing_algorithms") val proofSigningAlgorithms: List<String> = ALLOWED_PROOF_SIGNING_ALGORITHMS,
) {
    init {
        if (!keyless) {
            require(acceptJwt || acceptAttestation || acceptAndroidKeystoreAttestation) {
                "At least one proof type (jwt, attestation, or android_keystore_attestation) must be enabled"
            }
            require(proofSigningAlgorithms.isNotEmpty()) {
                "At least one proof signing algorithm must be enabled for key-bound credentials"
            }
            val allowedAlgs = ALLOWED_PROOF_SIGNING_ALGORITHMS.toSet()
            for (alg in proofSigningAlgorithms) {
                require(alg in allowedAlgs) {
                    "Unsupported proof signing algorithm '$alg'"
                }
            }
            val allowedLevels = ALLOWED_ATTACK_POTENTIAL_LEVELS.toSet()
            for (level in keyAttestationKeyStorage) {
                require(level in allowedLevels) {
                    "Unsupported key_storage attack potential level '$level'"
                }
            }
            for (level in keyAttestationUserAuthentication) {
                require(level in allowedLevels) {
                    "Unsupported user_authentication attack potential level '$level'"
                }
            }
        }
    }

    /**
     * Returns the ordered list of OpenID4VCI proof type names enabled by this policy.
     *
     * @return Proof type identifiers (empty when [keyless] is `true`).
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
     * Returns `true` when [publicKey] is compatible with at least one algorithm listed in
     * [proofSigningAlgorithms].
     *
     * @param publicKey Candidate device or proof public key.
     * @return `true` if allowed by this policy, `false` otherwise.
     */
    fun isPublicKeyAllowed(publicKey: PublicKey): Boolean = when (publicKey) {
        is EcPublicKey -> when (publicKey.curve) {
            EcCurve.P256 -> "ES256" in proofSigningAlgorithms
            EcCurve.P384 -> "ES384" in proofSigningAlgorithms
            EcCurve.P521 -> "ES512" in proofSigningAlgorithms
            EcCurve.ED25519, EcCurve.ED448 -> "EdDSA" in proofSigningAlgorithms
            else -> false
        }
        is RsaPublicKey -> "RS256" in proofSigningAlgorithms || "PS256" in proofSigningAlgorithms
        is MlDsaPublicKey -> when (publicKey.algorithm) {
            Algorithm.ML_DSA_44 -> "ML-DSA-44" in proofSigningAlgorithms
            Algorithm.ML_DSA_65 -> "ML-DSA-65" in proofSigningAlgorithms
            Algorithm.ML_DSA_87 -> "ML-DSA-87" in proofSigningAlgorithms
            else -> false
        }
        else -> false
    }

    /**
     * Returns the OpenID4VCI wire name for [androidKeyMintSecurityLevel].
     *
     * @return One of `"Software"`, `"TrustedEnvironment"`, or `"StrongBox"`.
     */
    fun keyMintSecurityLevelWireName(): String = when (androidKeyMintSecurityLevel) {
        AndroidKeystoreSecurityLevel.SOFTWARE -> "Software"
        AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT -> "TrustedEnvironment"
        AndroidKeystoreSecurityLevel.STRONG_BOX -> "StrongBox"
    }

    companion object {
        /** Allowlisted OpenID4VCI `proof_signing_alg_values_supported` identifiers in canonical order. */
        val ALLOWED_PROOF_SIGNING_ALGORITHMS: List<String> = listOf(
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

        /** Allowlisted OpenID4VCI Appendix D.2 `iso_18045_*` attack potential resistance levels. */
        val ALLOWED_ATTACK_POTENTIAL_LEVELS: List<String> = listOf(
            "iso_18045_high",
            "iso_18045_moderate",
            "iso_18045_enhanced-basic",
            "iso_18045_basic",
        )

        /**
         * Returns a keyless [ProofPolicy] with no accepted proof types.
         *
         * @return Keyless [ProofPolicy].
         */
        fun keyless(): ProofPolicy = ProofPolicy(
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

        /**
         * Returns the default key-bound [ProofPolicy] accepting `attestation` and
         * `android_keystore_attestation` (with `jwt` disabled).
         *
         * @return Default key-bound [ProofPolicy].
         */
        fun defaultKeyBound(): ProofPolicy = ProofPolicy()

        /**
         * Returns the default [ProofPolicy] for a configuration with [keyless] mode.
         *
         * @param keyless Whether the configuration defaults to keyless issuance.
         * @return Default [ProofPolicy].
         */
        fun defaultFor(keyless: Boolean): ProofPolicy = if (keyless) keyless() else defaultKeyBound()
    }
}

/**
 * Optional resolver mapping scoped `/p/{profileSlug}` URL path segments to validated [ProofPolicy]
 * instances.
 */
fun interface ProofPolicyResolver {
    /**
     * Resolves [profileSlug] to a [ProofPolicy].
     *
     * @param profileSlug URL path segment identifying the proof profile.
     * @return Resolved [ProofPolicy].
     * @throws IllegalArgumentException if [profileSlug] is malformed, unknown, or disallowed.
     */
    fun resolve(profileSlug: String): ProofPolicy
}
