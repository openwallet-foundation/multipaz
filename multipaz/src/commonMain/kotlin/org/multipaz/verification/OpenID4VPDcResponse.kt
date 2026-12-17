package org.multipaz.verification

import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.DataItem
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.openid.vp.VpToken

/**
 * A response using W3C Digital Credentials API using the `openid4vp-v1-signed`,
 * `openid4vp-v1-multisigned`, or `openid4vp-v1-unsigned` exchange protocols.
 *
 * @property vpToken the `vp_token` according to OpenID4VP.
 * @property sessionTranscript the `SessionTranscript` CBOR needed to verify embedded ISO mdoc responses.
 * @property state the optional `state` parameter returned in the response, or `null` if absent.
 */
class OpenID4VPDcResponse(
    val vpToken: JsonObject,
    val sessionTranscript: DataItem,
    val state: String? = null,
): DcResponse() {
    /**
     * Parses [vpToken] into a typed [VpToken].
     *
     * @return the parsed [VpToken].
     * @throws IllegalArgumentException if [vpToken] violates OpenID4VP 1.0 Section 8.1 encoding.
     */
    @Throws(IllegalArgumentException::class)
    fun toVpToken(): VpToken = VpToken.fromJson(vpToken)

    /**
     * Converts this response into a typed [AuthorizationResponse.Success].
     *
     * @return an [AuthorizationResponse.Success] built from [vpToken] and [state].
     * @throws IllegalArgumentException if [vpToken] or [state] is malformed.
     */
    @Throws(IllegalArgumentException::class)
    fun toAuthorizationResponse(): AuthorizationResponse.Success =
        AuthorizationResponse.Success(
            vpToken = toVpToken(),
            state = state,
        )
}