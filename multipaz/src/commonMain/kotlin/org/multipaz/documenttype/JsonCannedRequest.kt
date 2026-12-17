package org.multipaz.documenttype

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import kotlin.collections.component1
import kotlin.collections.component2
import kotlin.collections.iterator

/**
 * A class representing a request for claims.
 *
 * @param vct the verifiable credential type.
 * @param claimsToRequest the claims to request.
 * @param keyBound `true` if the document type uses cryptographic key binding, `false` if keyless.
 */
data class JsonCannedRequest(
    val vct: String,
    val claimsToRequest: List<DocumentAttribute>,
    val keyBound: Boolean = true,
) {
    /**
     * Generates DCQL for the request.
     *
     * @return a [JsonObject] with the DCQL for the request.
     */
    fun toDcql() = buildJsonObject {
        putJsonArray("credentials") {
            addJsonObject {
                put("id", JsonPrimitive("cred1"))
                put("format", JsonPrimitive("dc+sd-jwt"))
                if (!keyBound) {
                    put("require_cryptographic_holder_binding", JsonPrimitive(false))
                }
                putJsonObject("meta") {
                    put(
                        "vct_values",
                        buildJsonArray {
                            add(JsonPrimitive(vct))
                        }
                    )
                }
                putJsonArray("claims") {
                    for (claim in claimsToRequest) {
                        addJsonObject {
                            putJsonArray("path") {
                                claim.parentAttribute?.let { add(JsonPrimitive(it.identifier)) }
                                add(JsonPrimitive(claim.identifier))
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Generates DCQL for the request as a JSON string.
     *
     * @return a JSON-encoded string representing the DCQL for the request.
     */
    fun toDcqlString() = Json.encodeToString(toDcql())
}
