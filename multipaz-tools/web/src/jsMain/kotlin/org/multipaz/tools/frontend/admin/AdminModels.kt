@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.admin

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class AdminStatusDto(
    val enabled: Boolean,
    val authenticated: Boolean,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long? = null,
)

@Serializable
data class AdminLoginRequestDto(
    val password: String,
)

@Serializable
data class AddWalletRequestDto(
    val name: String,
    @SerialName("wallet_attestation_cert_pem") val walletAttestationCertPem: String,
    @SerialName("key_attestation_cert_pem") val keyAttestationCertPem: String,
)

@Serializable
data class UpdateWalletRequestDto(
    @SerialName("new_name") val newName: String? = null,
    @SerialName("wallet_attestation_cert_pem") val walletAttestationCertPem: String,
    @SerialName("key_attestation_cert_pem") val keyAttestationCertPem: String,
)

@Serializable
data class IdentityAddress(
    val formatted: String = "",
    val street: String = "",
    @SerialName("house_number") val houseNumber: String = "",
    val unit: String = "",
    val locality: String = "",
    val region: String = "",
    @SerialName("postal_code") val postalCode: String = "",
    val country: String = "",
    @SerialName("us_county_code") val usCountyCode: String = "",
)

@Serializable
data class IdentityProfile(
    @SerialName("given_name") val givenName: String,
    @SerialName("family_name") val familyName: String,
    @SerialName("birth_date") val birthDate: String,
    val sex: Int? = null,
    @SerialName("birth_place") val birthPlace: String = "",
    val nationality: List<String> = emptyList(),
    @SerialName("person_identifier") val personIdentifier: String = "",
    @SerialName("portrait_capture_date") val portraitCaptureDate: String = "",
    @SerialName("given_name_unicode") val givenNameUnicode: String = "",
    @SerialName("family_name_unicode") val familyNameUnicode: String = "",
    val address: IdentityAddress = IdentityAddress(),
    val height: Int? = null,
    val weight: Int? = null,
    @SerialName("eye_colour") val eyeColour: String = "",
    @SerialName("hair_colour") val hairColour: String = "",
    @SerialName("organ_donor") val organDonor: Int? = null,
)

@Serializable
data class UpsertIdentityRequestDto(
    val id: String? = null,
    @SerialName("given_name") val givenName: String,
    @SerialName("family_name") val familyName: String,
    @SerialName("birth_date") val birthDate: String,
    val sex: Int? = null,
    @SerialName("birth_place") val birthPlace: String? = null,
    val nationality: List<String>? = null,
    @SerialName("person_identifier") val personIdentifier: String? = null,
    @SerialName("portrait_capture_date") val portraitCaptureDate: String? = null,
    @SerialName("given_name_unicode") val givenNameUnicode: String? = null,
    @SerialName("family_name_unicode") val familyNameUnicode: String? = null,
    val address: IdentityAddress? = null,
    val height: Int? = null,
    val weight: Int? = null,
    @SerialName("eye_colour") val eyeColour: String? = null,
    @SerialName("hair_colour") val hairColour: String? = null,
    @SerialName("organ_donor") val organDonor: Int? = null,
    @SerialName("portrait_base64") val portraitBase64: String? = null,
    @SerialName("clear_portrait") val clearPortrait: Boolean = false,
    @SerialName("signature_base64") val signatureBase64: String? = null,
    @SerialName("clear_signature") val clearSignature: Boolean = false,
)

@Serializable
data class AdminIdentityDto(
    val id: String,
    @SerialName("built_in") val builtIn: Boolean,
    @SerialName("display_name") val displayName: String,
    val profile: IdentityProfile,
    @SerialName("portrait_url") val portraitUrl: String? = null,
    @SerialName("portrait_media_type") val portraitMediaType: String? = null,
    @SerialName("portrait_byte_size") val portraitByteSize: Int = 0,
    @SerialName("signature_url") val signatureUrl: String? = null,
    @SerialName("signature_media_type") val signatureMediaType: String? = null,
    @SerialName("signature_byte_size") val signatureByteSize: Int = 0,
)

@Serializable
data class AdminIssuedCredentialTypeSummaryDto(
    @SerialName("configuration_id") val configurationId: String,
    val name: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    @SerialName("logo_url") val logoUrl: String,
    @SerialName("instance_count") val instanceCount: Int,
    @SerialName("total_credentials") val totalCredentials: Int,
    @SerialName("active_credentials") val activeCredentials: Int,
    @SerialName("revoked_credentials") val revokedCredentials: Int,
    @SerialName("expired_credentials") val expiredCredentials: Int,
    @SerialName("last_issued_at_epoch_seconds") val lastIssuedAtEpochSeconds: Long? = null,
)

@Serializable
data class AdminWalletInstanceDto(
    @SerialName("instance_id") val instanceId: String,
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("wallet_name") val walletName: String,
    @SerialName("client_id") val clientId: String,
    @SerialName("client_key_thumbprint") val clientKeyThumbprint: String,
    @SerialName("flow_type") val flowType: String,
    @SerialName("identity_id") val identityId: String,
    @SerialName("holder_name") val holderName: String,
    @SerialName("card_title") val cardTitle: String,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("last_issued_at_epoch_seconds") val lastIssuedAtEpochSeconds: Long,
    @SerialName("last_client_ip") val lastClientIp: String,
    @SerialName("client_ips") val clientIps: List<String> = emptyList(),
    @SerialName("total_credentials") val totalCredentials: Int,
    @SerialName("active_credentials") val activeCredentials: Int,
    @SerialName("revoked_credentials") val revokedCredentials: Int,
    @SerialName("expired_credentials") val expiredCredentials: Int,
    @SerialName("revoked_all_at_epoch_seconds") val revokedAllAtEpochSeconds: Long? = null,
)

@Serializable
data class AdminIssuedCredentialDto(
    val id: String,
    @SerialName("instance_id") val instanceId: String,
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("iaca_root") val iacaRoot: String,
    @SerialName("issuer_signing_alg") val issuerSigningAlg: String,
    @SerialName("use_legacy_cose_alg") val useLegacyCoseAlg: Boolean,
    @SerialName("digest_alg") val digestAlg: String,
    @SerialName("client_ip") val clientIp: String,
    @SerialName("issued_at_epoch_seconds") val issuedAtEpochSeconds: Long,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
    @SerialName("is_refresh") val isRefresh: Boolean,
    @SerialName("status_list_id") val statusListId: String? = null,
    @SerialName("status_list_uri") val statusListUri: String? = null,
    @SerialName("status_list_index") val statusListIndex: Int? = null,
    @SerialName("identifier_list_id") val identifierListId: String? = null,
    @SerialName("identifier_list_uri") val identifierListUri: String? = null,
    @SerialName("identifier_list_identifier_hex") val identifierListIdentifierHex: String? = null,
    val status: String,
    @SerialName("revoked_at_epoch_seconds") val revokedAtEpochSeconds: Long? = null,
)

@Serializable
data class AdminWalletInstanceDetailDto(
    val instance: AdminWalletInstanceDto,
    val credentials: List<AdminIssuedCredentialDto>,
)
