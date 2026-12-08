package org.multipaz.verification

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.allowsKeyless

/**
 * Details about query for a particular credential in DCQL query.
 *
 * @property id id of the query
 * @property multiple true if multiple credentials of the given type should be returned
 */
@CborSerializable
sealed class QueryData {
    abstract val id: String?
    abstract val multiple: Boolean

    companion object {
        private fun requireNonEmptyString(
            obj: JsonObject,
            key: String,
            context: String,
        ): String {
            val prim = obj[key] as? JsonPrimitive
            require(prim != null && prim.isString && prim.content.isNotEmpty()) {
                "'$key' is missing or invalid in $context"
            }
            return prim.content
        }

        private fun optionalBoolean(
            obj: JsonObject,
            key: String,
            context: String,
        ): Boolean? {
            val elem = obj[key] ?: return null
            val prim = elem as? JsonPrimitive
            return prim?.takeIf { !it.isString }?.booleanOrNull
                ?: throw IllegalArgumentException("'$key' must be a boolean in $context")
        }

        /**
         * Extract [QueryData] for each requested document from DCQL query.
         *
         * @param dcql DCQL query
         * @return [QueryData] for each requested document
         * @throws IllegalArgumentException if [dcql] is malformed or unsupported
         */
        fun fromDcql(dcql: JsonObject): List<QueryData> {
            val credentials = dcql["credentials"] as? JsonArray
                ?: throw IllegalArgumentException("'credentials' is missing or invalid")
            require(credentials.isNotEmpty()) {
                "'credentials' must not be empty"
            }
            return credentials.map { credential ->
                val c = credential as? JsonObject
                    ?: throw IllegalArgumentException("only objects are allowed in 'credentials' array")
                val id = requireNonEmptyString(c, "id", "a credential query")
                val format = requireNonEmptyString(c, "format", "credential query '$id'")
                val meta = c["meta"] as? JsonObject
                    ?: throw IllegalArgumentException("'meta' is missing or invalid in credential query '$id'")
                val claimsElem = c["claims"]
                val claims = if (claimsElem == null) {
                    JsonArray(emptyList())
                } else {
                    claimsElem as? JsonArray
                        ?: throw IllegalArgumentException("'claims' must be a JSON array in credential query '$id'")
                }
                val multiple = optionalBoolean(c, "multiple", "credential query '$id'") ?: false
                when (format) {
                    "dc+sd-jwt" -> {
                        val vctArray = meta["vct_values"] as? JsonArray
                            ?: throw IllegalArgumentException(
                                "'meta.vct_values' is missing or invalid in credential query '$id'"
                            )
                        require(vctArray.isNotEmpty()) {
                            "'meta.vct_values' must not be empty in credential query '$id'"
                        }
                        val keyBindingRequired = optionalBoolean(
                            c,
                            "require_cryptographic_holder_binding",
                            "credential query '$id'",
                        ) ?: true
                        SdJwtQueryData(
                            id = id,
                            multiple = multiple,
                            vct = vctArray.map { entry ->
                                val prim = entry as? JsonPrimitive
                                prim?.takeIf { it.isString && it.content.isNotEmpty() }?.content
                                    ?: throw IllegalArgumentException(
                                        "'meta.vct_values' is not an array of non-empty strings in credential " +
                                            "query '$id'"
                                    )
                            },
                            keyBindingRequired = keyBindingRequired,
                        )
                    }
                    "mso_mdoc", "mso_mdoc_zk" -> {
                        val docType = requireNonEmptyString(meta, "doctype_value", "'meta' of credential query '$id'")
                        val namespaces = claims.map { claim ->
                            val cl = claim as? JsonObject
                                ?: throw IllegalArgumentException("invalid claim in credential query '$id'")
                            val path = cl["path"] as? JsonArray
                                ?: throw IllegalArgumentException(
                                    "claim path is missing or invalid in credential query '$id'"
                                )
                            if (path.size != 2) {
                                throw IllegalArgumentException("invalid claim path in credential query '$id'")
                            }
                            val nsPrim = path[0] as? JsonPrimitive
                            val dePrim = path[1] as? JsonPrimitive
                            if (nsPrim == null || !nsPrim.isString || dePrim == null || !dePrim.isString) {
                                throw IllegalArgumentException("invalid claim path in credential query '$id'")
                            }
                            val claimIdentifier = if (cl.containsKey("id")) {
                                requireNonEmptyString(cl, "id", "claim in credential query '$id'")
                            } else {
                                null
                            }
                            nsPrim.content to MdocQueryData.QueryClaim(
                                name = dePrim.content,
                                identifier = claimIdentifier,
                            )
                        }.groupBy(keySelector = { it.first }).values.map { list ->
                            MdocQueryData.QueryNamespace(
                                namespace = list.first().first,
                                claims = list.map { it.second }
                            )
                        }
                        val isZk = format == "mso_mdoc_zk"
                        val zkSystemSpecIds = if (isZk) {
                            meta["zk_system_type"]?.let { zkElem ->
                                val zkArray = zkElem as? JsonArray
                                    ?: throw IllegalArgumentException(
                                        "'meta.zk_system_type' in credential query '$id' " +
                                            "must be a JSON array"
                                    )
                                zkArray.map { specElem ->
                                    val specObj = specElem as? JsonObject
                                        ?: throw IllegalArgumentException(
                                            "'meta.zk_system_type' entry is invalid in " +
                                                "credential query '$id'"
                                        )
                                    requireNonEmptyString(
                                        specObj,
                                        "id",
                                        "'meta.zk_system_type' entry in credential query '$id'",
                                    )
                                }
                            }
                        } else {
                            emptyList()
                        }
                        val keyBindingRequired = if (isZk) {
                            true
                        } else {
                            optionalBoolean(
                                c,
                                "require_cryptographic_holder_binding",
                                "credential query '$id'",
                            ) ?: true
                        }
                        MdocQueryData(
                            id = id,
                            multiple = multiple,
                            docType = docType,
                            namespaces = namespaces,
                            zkRequested = isZk,
                            zkRequired = isZk,
                            zkSystemSpecIds = zkSystemSpecIds,
                            keyBindingRequired = keyBindingRequired,
                        )
                    }
                    else -> throw IllegalArgumentException("'format' value '$format' is invalid in credential query '$id'")
                }
            }
        }

        /**
         * Extract [QueryData] for each requested document from ISO 18013 credential request.
         *
         * Note: [MdocQueryData.id] and [MdocQueryData.QueryClaim.identifier] will be set to null
         * as ISO 18013 credential request does not contain this info.
         *
         * @param deviceRequest ISO 18013 credential request
         * @return [QueryData] for each requested document
         */
        fun fromDeviceRequest(deviceRequest: DeviceRequest): List<MdocQueryData> {
            return deviceRequest.docRequests.map { docRequest ->
                val zkRequest = docRequest.docRequestInfo?.zkRequest
                MdocQueryData(
                    id = null,
                    multiple = docRequest.docRequestInfo?.uniqueDocSetRequired == false,
                    docType = docRequest.docType,
                    namespaces = docRequest.nameSpaces.map { (namespace, claims) ->
                        MdocQueryData.QueryNamespace(
                            namespace = namespace,
                            claims = claims.map { (name, _) ->
                                MdocQueryData.QueryClaim(
                                    name = name,
                                    identifier = null
                                )
                            }
                        )
                    },
                    zkRequested = zkRequest != null,
                    zkRequired = zkRequest?.zkRequired == true,
                    zkSystemSpecIds = zkRequest?.systemSpecs?.map { it.id },
                    keyBindingRequired = !(docRequest.allowsKeyless(deviceRequest) && zkRequest == null),
                )
            }
        }
    }
}