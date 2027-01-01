package org.multipaz.provisioning.openid4vci

/**
 * Describes what an OpenID4VCI credential offer is for.
 *
 * The values come from the offer as is and are not checked against the issuer metadata.
 *
 * @property issuerUrl issuer identifier (server URL).
 * @property credentialIds offered credential configuration ids without duplicates, in the order
 *   they appear in the offer; never empty.
 */
data class OpenID4VCIOfferInfo(
    val issuerUrl: String,
    val credentialIds: List<String>,
)
