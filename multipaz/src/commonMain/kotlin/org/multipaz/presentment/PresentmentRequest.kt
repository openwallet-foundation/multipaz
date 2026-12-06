package org.multipaz.presentment

import kotlinx.serialization.json.JsonObject
import org.multipaz.mdoc.request.DeviceRequest

/**
 * Base class for the parsed credential request associated with a [PresentmentData].
 */
sealed class PresentmentRequest {
    /**
     * An ISO/IEC 18013-5 [DeviceRequest].
     *
     * @property deviceRequest the parsed [DeviceRequest].
     */
    data class Iso18013(
        val deviceRequest: DeviceRequest,
    ) : PresentmentRequest()

    /**
     * An OpenID4VP Authorization Request.
     *
     * @property request the decoded OpenID4VP Authorization Request [JsonObject].
     * @property requestJwt the signed request JWS when the request was signed — either a compact
     *   JWS string (single-signed W3C Digital Credentials API or URI scheme) or a JWS JSON
     *   Serialization string (multisigned W3C Digital Credentials API) — or `null` for an
     *   unsigned request.
     */
    data class OpenID4VP(
        val request: JsonObject,
        val requestJwt: String? = null,
    ) : PresentmentRequest()
}
