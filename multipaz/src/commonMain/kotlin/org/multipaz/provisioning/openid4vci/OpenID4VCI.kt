package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import org.multipaz.provisioning.ProvisioningClient
import org.multipaz.provisioning.ProvisioningMetadata

/**
 * Utilities for provisioning through OpenID4VCI protocol.
 */
object OpenID4VCI {
    /**
     * Creates [ProvisioningClient] for Openid4Vci from a credential offer.
     *
     * @param offerUri credential offer URI (e.g. `openid-credential-offer://...`).
     * @param clientPreferences OpenID4VCI client parameters.
     * @param origin verified caller origin from a trusted platform mechanism (such as the W3C
     *   Digital Credentials API), or `null` for untrusted sources (such as QR codes or deep
     *   links). Out-of-spec inline `credential_issuer_metadata` and `authorization_server_metadata`
     *   in the offer are only used when [origin] matches the issuer / authorization server origin
     *   and are never written to the shared issuer metadata cache; otherwise standard `.well-known`
     *   discovery is performed.
     * @param credentialId which of the offered credential configuration ids to provision (see
     *   [getOfferInfo]), or `null` to use the first one in the offer.
     * @return new [ProvisioningClient].
     * @throws IllegalArgumentException if [credentialId] is not in the offer.
     */
    suspend fun createClientFromOffer(
        offerUri: String,
        clientPreferences: OpenID4VCIClientPreferences,
        origin: String? = null,
        credentialId: String? = null,
    ): ProvisioningClient = OpenID4VCIProvisioningClient.createFromOffer(
        offerUri = offerUri,
        clientPreferences = clientPreferences,
        origin = origin,
        credentialId = credentialId,
    )

    /**
     * Reads which credentials a credential offer is for, without starting provisioning.
     *
     * Use this to let the user choose when an offer names several credentials, then pass the
     * choice as `credentialId` to [createClientFromOffer]. An offer given by reference
     * (`credential_offer_uri`) is fetched from the server on every call.
     *
     * @param offerUri credential offer URI (e.g. `openid-credential-offer://...`).
     * @param httpClient HTTP client, used if the offer is given by reference.
     * @return issuer and credential configuration ids in the offer.
     */
    suspend fun getOfferInfo(
        offerUri: String,
        httpClient: HttpClient,
    ): OpenID4VCIOfferInfo {
        val offer = CredentialOffer.parseCredentialOffer(offerUri, httpClient)
        return OpenID4VCIOfferInfo(
            issuerUrl = offer.issuerUri,
            credentialIds = offer.offeredConfigurationIds,
        )
    }

    /**
     * Creates [ProvisioningClient] for Openid4Vci from the issuer configuration.
     *
     * @param issuerUrl issuer identifier (server URL)
     * @param credentialId credential configuration id
     * @param clientPreferences OpenID4VCI client parameters
     * @return new [ProvisioningClient]
     */
    suspend fun createClientCredentialId(
        issuerUrl: String,
        credentialId: String,
        clientPreferences: OpenID4VCIClientPreferences
    ): ProvisioningClient = OpenID4VCIProvisioningClient.createFromCredentialId(
        issuerUrl, credentialId, clientPreferences)

    /**
     * Fetches metadata from the server for the given issuer.
     *
     * @param issuerUrl issuer identifier (server URL)
     * @param httpClient HTTP client
     * @param clientPreferences OpenID4VCI client parameters
     * @return metadata that includes all supported credential configurations
     */
    suspend fun getMetadata(
        issuerUrl: String,
        httpClient: HttpClient,
        clientPreferences: OpenID4VCIClientPreferences
    ): ProvisioningMetadata =
        OpenID4VCIProvisioningClient.getMetadata(issuerUrl, httpClient, clientPreferences)
}