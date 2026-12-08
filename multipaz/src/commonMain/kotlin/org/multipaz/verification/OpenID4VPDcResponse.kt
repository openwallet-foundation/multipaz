package org.multipaz.verification

import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.DataItem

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
): DcResponse()