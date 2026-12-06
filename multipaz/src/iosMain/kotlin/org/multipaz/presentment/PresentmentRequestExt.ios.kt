package org.multipaz.presentment

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/**
 * Serializes [PresentmentRequest.OpenID4VP.request] as a JSON string for Swift callers, since
 * `kotlinx.serialization.json.JsonObject` is unavailable in Objective-C/Swift interop headers.
 *
 * @return the serialized OpenID4VP Authorization Request JSON string.
 */
fun PresentmentRequest.OpenID4VP.requestJsonString(): String =
    Json.encodeToString(JsonObject.serializer(), request)
