package org.multipaz.openid

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Standard OpenID4VP 1.0 Section 8.5 and OAuth 2.0 error codes.
 */
object OpenID4VPErrorCode {
    /** The request is missing a required parameter or is otherwise malformed. */
    const val INVALID_REQUEST = "invalid_request"

    /** Client authentication or `client_id` validation failed. */
    const val INVALID_CLIENT = "invalid_client"

    /** The end-user denied the request, failed authentication, or lacked matching credentials. */
    const val ACCESS_DENIED = "access_denied"

    /** The requested scope value is invalid, unknown, or malformed. */
    const val INVALID_SCOPE = "invalid_scope"

    /** The wallet does not support any of the formats or algorithms requested by the verifier. */
    const val VP_FORMATS_NOT_SUPPORTED = "vp_formats_not_supported"

    /** The `request_uri_method` parameter value is invalid or unsupported. */
    const val INVALID_REQUEST_URI_METHOD = "invalid_request_uri_method"

    /** The `transaction_data` parameter is malformed or cannot be processed for the credentials. */
    const val INVALID_TRANSACTION_DATA = "invalid_transaction_data"

    /** The wallet is temporarily unavailable or unable to process the request. */
    const val WALLET_UNAVAILABLE = "wallet_unavailable"
}

/**
 * Exception thrown by verifier response processors when a wallet returns an OpenID4VP 1.0
 * Section 8.5 error response (`error`, optional `error_description`, optional `state`) instead of
 * a `vp_token`.
 *
 * @property error the OAuth 2.0 / OpenID4VP error code (e.g., [OpenID4VPErrorCode.ACCESS_DENIED]).
 * @property errorDescription optional human-readable error description, or `null`.
 * @property state echoed `state` parameter from the error response, or `null`.
 */
class OpenID4VPErrorResponseException(
    val error: String,
    val errorDescription: String? = null,
    val state: String? = null,
) : Exception(
    "OpenID4VP error '$error'" + (errorDescription?.let { ": $it" } ?: "")
) {
    init {
        validateOpenID4VPErrorCode(error)
        errorDescription?.let { validateOpenID4VPErrorDescription(it) }
    }
}

/**
 * Validates [error] against RFC 6749 `NQCHAR` (`%x21 / %x23-5B / %x5D-7E`), requiring a
 * non-empty printable ASCII string excluding `"` and `\`.
 *
 * @throws IllegalArgumentException if [error] is empty or contains disallowed characters.
 */
@Throws(IllegalArgumentException::class)
internal fun validateOpenID4VPErrorCode(error: String) {
    require(error.isNotEmpty()) {
        "OpenID4VP 'error' must not be empty"
    }
    for (ch in error) {
        val code = ch.code
        val valid = code in 0x21..0x7E && ch != '"' && ch != '\\'
        require(valid) {
            "OpenID4VP 'error' contains invalid character"
        }
    }
}

/**
 * Validates optional [errorDescription], rejecting ASCII control characters (`0x00..0x1F`, `0x7F`)
 * such as CR/LF to prevent log or header injection.
 *
 * @throws IllegalArgumentException if [errorDescription] contains ASCII control characters.
 */
@Throws(IllegalArgumentException::class)
internal fun validateOpenID4VPErrorDescription(errorDescription: String) {
    for (ch in errorDescription) {
        val code = ch.code
        require(code >= 0x20 && code != 0x7F) {
            "OpenID4VP 'error_description' contains control character"
        }
    }
}

/**
 * Extracts and validates an OpenID4VP 1.0 Section 8.5 error payload from [obj] and throws
 * [OpenID4VPErrorResponseException] carrying [responseState].
 */
internal fun extractOpenID4VPErrorFromJson(
    obj: JsonObject,
    responseState: String?,
): Nothing {
    val errorPrim = obj["error"] as? JsonPrimitive
    require(errorPrim != null && errorPrim.isString) {
        "'error' in OpenID4VP response must be a string"
    }
    val errorDescription = if (obj.containsKey("error_description")) {
        val descPrim = obj["error_description"] as? JsonPrimitive
        require(descPrim != null && descPrim.isString) {
            "'error_description' in OpenID4VP response must be a string"
        }
        descPrim.content
    } else {
        null
    }
    throw OpenID4VPErrorResponseException(
        error = errorPrim.content,
        errorDescription = errorDescription,
        state = responseState,
    )
}

/**
 * Extracts and validates an OpenID4VP 1.0 Section 8.5 error payload from form-encoded [params]
 * and throws [OpenID4VPErrorResponseException] carrying [responseState].
 */
internal fun extractOpenID4VPErrorFromParams(
    params: Map<String, String>,
    responseState: String?,
): Nothing {
    val error = params["error"]
        ?: throw IllegalArgumentException("'error' in OpenID4VP response is missing")
    val errorDescription = params["error_description"]
    throw OpenID4VPErrorResponseException(
        error = error,
        errorDescription = errorDescription,
        state = responseState,
    )
}
