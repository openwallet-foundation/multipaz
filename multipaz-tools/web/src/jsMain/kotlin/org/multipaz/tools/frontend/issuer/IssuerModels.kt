@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.issuer

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class IssuerCertSummaryDto(
    val subject: String,
    val issuer: String,
    val algorithm: String,
    @SerialName("not_before_epoch_seconds") val notBeforeEpochSeconds: Long,
    @SerialName("not_after_epoch_seconds") val notAfterEpochSeconds: Long,
    @SerialName("sha256_fingerprint") val sha256Fingerprint: String,
    @SerialName("cert_pem") val certPem: String,
)

@Serializable
data class WalletCertSummaryDto(
    val subject: String,
    @SerialName("subject_common_name") val subjectCommonName: String,
    val issuer: String,
    val algorithm: String,
    @SerialName("not_before_epoch_seconds") val notBeforeEpochSeconds: Long,
    @SerialName("not_after_epoch_seconds") val notAfterEpochSeconds: Long,
    @SerialName("sha256_fingerprint") val sha256Fingerprint: String,
    @SerialName("cert_pem") val certPem: String,
)

@Serializable
data class TrustedWalletDto(
    val name: String,
    @SerialName("wallet_attestation_cert") val walletAttestationCert: WalletCertSummaryDto,
    @SerialName("key_attestation_cert") val keyAttestationCert: WalletCertSummaryDto,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
)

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
    @SerialName("proof_signing_algorithms") val proofSigningAlgorithms: List<String> = DEFAULT_PROOF_SIGNING_ALGORITHMS,
) {
    companion object {
        val DEFAULT_PROOF_SIGNING_ALGORITHMS: List<String> = listOf(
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

@Serializable
data class CredentialConfigSummaryDto(
    @SerialName("configuration_id") val configurationId: String,
    val scope: String,
    val name: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    @SerialName("logo_url") val logoUrl: String,
    val keyless: Boolean,
    @SerialName("requires_identity") val requiresIdentity: Boolean = true,
    @SerialName("supports_keyless") val supportsKeyless: Boolean = true,
    @SerialName("default_proof_policy") val defaultProofPolicy: ProofPolicyDto = ProofPolicyDto(),
    @SerialName("proof_types") val proofTypes: List<String>,
    @SerialName("proof_signing_algorithms") val proofSigningAlgorithms: List<String>,
    @SerialName("cryptographic_binding_methods") val cryptographicBindingMethods: List<String>,
)

@Serializable
data class IacaRootSummaryDto(
    val id: String,
    @SerialName("display_name") val displayName: String,
    val algorithm: String,
    @SerialName("default_ds_algorithm") val defaultDsAlgorithm: String,
    val subject: String,
    val issuer: String,
    @SerialName("not_before_epoch_seconds") val notBeforeEpochSeconds: Long,
    @SerialName("not_after_epoch_seconds") val notAfterEpochSeconds: Long,
    @SerialName("sha256_fingerprint") val sha256Fingerprint: String,
    @SerialName("pem_url") val pemUrl: String,
    @SerialName("der_url") val derUrl: String,
    @SerialName("cert_pem") val certPem: String,
)

@Serializable
data class SigningAlgorithmOptionDto(
    val id: String,
    val label: String,
    val group: String,
    @SerialName("allowed_for_mdoc") val allowedForMdoc: Boolean,
    @SerialName("allowed_for_sd_jwt") val allowedForSdJwt: Boolean,
    @SerialName("cose_alg_id") val coseAlgId: Int? = null,
    @SerialName("legacy_cose_alg_id") val legacyCoseAlgId: Int? = null,
    @SerialName("legacy_cose_alg_name") val legacyCoseAlgName: String? = null,
    @SerialName("jose_alg") val joseAlg: String,
)

@Serializable
data class DigestAlgorithmOptionDto(
    val id: String,
    val label: String,
)

@Serializable
data class KeyAuthorizationsDto(
    val namespaces: List<String> = emptyList(),
    @SerialName("data_elements") val dataElements: Map<String, List<String>> = emptyMap(),
)

@Serializable
data class KnownMdocTransactionDto(
    val identifier: String,
    @SerialName("display_name") val displayName: String,
    @SerialName("open_id4vp_namespace") val openId4VpNamespace: String,
)

@Serializable
data class CredentialSigningProfileDto(
    @SerialName("iaca_root") val iacaRoot: String = "p384",
    @SerialName("issuer_signing_algorithm") val issuerSigningAlgorithm: String = "ESP256",
    @SerialName("digest_algorithm") val digestAlgorithm: String = "SHA256",
    @SerialName("cose_alg_style") val coseAlgStyle: String = "legacy",
)

@Serializable
data class CredentialCryptoOptionsDto(
    val profiles: List<CredentialSigningProfileDto> = listOf(CredentialSigningProfileDto()),
)

@Serializable
data class CredentialRevocationOptionsDto(
    @SerialName("use_status_list") val useStatusList: Boolean = true,
    @SerialName("use_identifier_list") val useIdentifierList: Boolean = false,
) {
    companion object {
        fun defaultForFormat(format: String): CredentialRevocationOptionsDto =
            CredentialRevocationOptionsDto(
                useStatusList = format != "mso_mdoc",
                useIdentifierList = format == "mso_mdoc",
            )
    }
}

@Serializable
data class IssuerInfoDto(
    @SerialName("issuer_url") val issuerUrl: String,
    @SerialName("credential_issuer_metadata_url") val credentialIssuerMetadataUrl: String,
    @SerialName("oauth_authorization_server_metadata_url") val oauthAuthorizationServerMetadataUrl: String,
    @SerialName("iaca_pem_url") val iacaPemUrl: String,
    @SerialName("iaca_der_url") val iacaDerUrl: String,
    val iaca: IssuerCertSummaryDto,
    val ds: IssuerCertSummaryDto,
    @SerialName("iaca_roots") val iacaRoots: List<IacaRootSummaryDto> = emptyList(),
    @SerialName("supported_issuer_signing_algorithms") val supportedIssuerSigningAlgorithms: List<SigningAlgorithmOptionDto> = emptyList(),
    @SerialName("supported_digest_algorithms") val supportedDigestAlgorithms: List<DigestAlgorithmOptionDto> = emptyList(),
    @SerialName("known_mdoc_transactions") val knownMdocTransactions: List<KnownMdocTransactionDto> = emptyList(),
    val wallets: List<TrustedWalletDto>,
    @SerialName("wallet_onboarding_issue_url") val walletOnboardingIssueUrl: String,
    val credentials: List<CredentialConfigSummaryDto>,
)

@Serializable
data class IdentitySummaryDto(
    val id: String,
    @SerialName("built_in") val builtIn: Boolean,
    @SerialName("display_name") val displayName: String,
    @SerialName("given_name") val givenName: String,
    @SerialName("family_name") val familyName: String,
    @SerialName("birth_date") val birthDate: String,
    @SerialName("portrait_url") val portraitUrl: String? = null,
    @SerialName("portrait_media_type") val portraitMediaType: String,
    @SerialName("portrait_byte_size") val portraitByteSize: Int,
    @SerialName("signature_url") val signatureUrl: String? = null,
    @SerialName("signature_media_type") val signatureMediaType: String? = null,
    @SerialName("signature_byte_size") val signatureByteSize: Int = 0,
)

@Serializable
data class EnumOptionDto(
    val value: String,
    val label: String,
)

@Serializable
data class DrivingPrivilegeRowDto(
    @SerialName("vehicle_category_code") val vehicleCategoryCode: String,
    @SerialName("issue_date") val issueDate: String = "",
    @SerialName("expiry_date") val expiryDate: String = "",
)

@Serializable
data class ImageFieldValueDto(
    @SerialName("media_type") val mediaType: String,
    @SerialName("byte_size") val byteSize: Int,
    @SerialName("preview_url") val previewUrl: String? = null,
    @SerialName("raw_base64") val rawBase64: String? = null,
    @SerialName("unmodified_ref") val unmodifiedRef: String? = null,
    @SerialName("max_bytes") val maxBytes: Int? = null,
)

@Serializable
data class ClaimFieldDto(
    val id: String,
    val label: String,
    val type: String,
    val mandatory: Boolean,
    val included: Boolean,
    val derived: Boolean = false,
    val value: String? = null,
    @SerialName("list_value") val listValue: List<String>? = null,
    val options: List<EnumOptionDto>? = null,
    @SerialName("image_value") val imageValue: ImageFieldValueDto? = null,
    @SerialName("driving_privileges") val drivingPrivileges: List<DrivingPrivilegeRowDto>? = null,
    val modified: Boolean = false,
    val randomizer: String? = null,
)

@Serializable
data class ClaimNamespaceGroupDto(
    val id: String,
    val label: String,
    val fields: List<ClaimFieldDto>,
)

@Serializable
data class CredentialClaimsDraft(
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    @SerialName("identity_id") val identityId: String,
    @SerialName("has_derived_age_fields") val hasDerivedAgeFields: Boolean = false,
    @SerialName("derived_age_auto_sync") val derivedAgeAutoSync: Boolean = true,
    @SerialName("derived_age_source_birth_date") val derivedAgeSourceBirthDate: String? = null,
    val groups: List<ClaimNamespaceGroupDto>,
    @SerialName("crypto_options") val cryptoOptions: CredentialCryptoOptionsDto = CredentialCryptoOptionsDto(),
    @SerialName("supports_key_authorizations") val supportsKeyAuthorizations: Boolean = false,
    @SerialName("supports_portrait_equivalence") val supportsPortraitEquivalence: Boolean = false,
    @SerialName("key_authorizations") val keyAuthorizations: KeyAuthorizationsDto? = null,
    @SerialName("supports_keyless") val supportsKeyless: Boolean = true,
    @SerialName("proof_policy") val proofPolicy: ProofPolicyDto? = null,
    @SerialName("revocation_options") val revocationOptions: CredentialRevocationOptionsDto? = null,
)

@Serializable
data class RandomizeFieldResponseDto(
    val kind: String,
    val value: String? = null,
    @SerialName("driving_privileges") val drivingPrivileges: List<DrivingPrivilegeRowDto>? = null,
)

@Serializable
data class PreauthorizedOfferRequestDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("identity_id") val identityId: String? = null,
    @SerialName("tx_kind") val txKind: String = "none",
    @SerialName("tx_prompt") val txPrompt: String? = null,
    @SerialName("url_scheme") val urlScheme: String = "openid-credential-offer",
    val draft: CredentialClaimsDraft? = null,
    @SerialName("proof_policy") val proofPolicy: ProofPolicyDto? = null,
)

@Serializable
data class PreauthorizedOfferResponseDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("offer_uri") val offerUri: String,
    @SerialName("offer_json") val offerJson: String,
    @SerialName("tx_code") val txCode: String? = null,
    @SerialName("tx_prompt") val txPrompt: String? = null,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
)

@Serializable
data class AuthorizeSessionInfoDto(
    @SerialName("request_uri") val requestUri: String,
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("credential_name") val credentialName: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    val scope: String,
    @SerialName("client_id") val clientId: String,
    @SerialName("wallet_name") val walletName: String,
    @SerialName("redirect_host") val redirectHost: String,
    @SerialName("requires_identity") val requiresIdentity: Boolean = true,
    @SerialName("proof_policy") val proofPolicy: ProofPolicyDto = ProofPolicyDto(),
    @SerialName("proof_profile_slug") val proofProfileSlug: String? = null,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
)

@Serializable
data class AuthorizeDecisionRequestDto(
    @SerialName("request_uri") val requestUri: String,
    val approved: Boolean,
    @SerialName("identity_id") val identityId: String? = null,
    val draft: CredentialClaimsDraft? = null,
)

@Serializable
data class AuthorizeDecisionResponseDto(
    @SerialName("redirect_url") val redirectUrl: String,
)

@Serializable
data class ImagePreviewRequestDto(
    @SerialName("raw_base64") val rawBase64: String? = null,
    @SerialName("unmodified_ref") val unmodifiedRef: String? = null,
    @SerialName("max_bytes") val maxBytes: Int? = null,
)

@Serializable
data class ImagePreviewResponseDto(
    @SerialName("media_type") val mediaType: String,
    @SerialName("byte_size") val byteSize: Int,
    @SerialName("preview_data_uri") val previewDataUri: String,
)

@Serializable
data class CardArtPreviewRequestDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("identity_id") val identityId: String? = null,
    val draft: CredentialClaimsDraft? = null,
)

@Serializable
data class CardArtPreviewResponseDto(
    val title: String,
    @SerialName("data_url") val dataUrl: String,
)

@Serializable
data class MpzPassGenerateRequestDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("identity_id") val identityId: String? = null,
    val draft: CredentialClaimsDraft? = null,
    val keyless: Boolean? = null,
    @SerialName("device_key_algorithm") val deviceKeyAlgorithm: String = "P256",
    @SerialName("credential_count") val credentialCount: Int = 1,
    @SerialName("user_authentication_required") val userAuthenticationRequired: Boolean = false,
    val shareable: Boolean = false,
    @SerialName("sign_pass_envelope") val signPassEnvelope: Boolean = true,
    @SerialName("include_claim_groups_metadata") val includeClaimGroupsMetadata: Boolean = true,
    @SerialName("include_iso_mdoc_claims_metadata") val includeIsoMdocClaimsMetadata: Boolean = true,
    @SerialName("include_sd_jwt_vc_claims_metadata") val includeSdJwtVcClaimsMetadata: Boolean = true,
)

@Serializable
data class MpzPassGenerateResponseDto(
    @SerialName("configuration_id") val configurationId: String,
    val token: String,
    val filename: String,
    @SerialName("download_url") val downloadUrl: String,
    @SerialName("byte_size") val byteSize: Int,
    @SerialName("credential_count") val credentialCount: Int,
    val keyless: Boolean,
    @SerialName("signed_envelope") val signedEnvelope: Boolean,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
)
