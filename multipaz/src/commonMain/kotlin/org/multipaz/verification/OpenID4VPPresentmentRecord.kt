package org.multipaz.verification

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.DataItem
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.VpToken
import org.multipaz.presentment.TransactionData
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import kotlin.time.Instant

/**
 * [PresentmentRecord] for OpenID4VP presentations.
 *
 * Supports both `mso_mdoc` and `dc+sd-jwt` credential formats within a single VP token.
 *
 * @property vpToken JSON-encoded VP token containing the credential responses, structured as
 *  a JSON object mapping credential IDs to arrays of credential response strings.
 * @property vpRequest raw OpenID4VP request (extracted from signed JWT enveloped if needed).
 * @property mdocSessionTranscript CBOR `SessionTranscript` used for mdoc device authentication;
 *     required when any credential uses `mso_mdoc` format.
 * @property expectedAudience the expected Key Binding JWT `aud` claim value, or `null` to derive
 *     allowed audience(s) from [vpRequest]. For `dc_api` / `dc_api.jwt` requests with
 *     `expected_origins`, all origins prefixed with `origin:` are permitted. For unsigned
 *     `dc_api` requests without `expected_origins`, no audience is derived from `client_id`
 *     and key-bound SD-JWT verification fails closed unless [expectedAudience] is explicitly
 *     provided. Callers remain responsible for verifier trust-anchor and profile policy checks.
 */
class OpenID4VPPresentmentRecord(
    val vpToken: String,
    val vpRequest: String,
    val mdocSessionTranscript: DataItem?,
    val expectedAudience: String? = null,
): PresentmentRecord() {
    /**
     * Parses [vpToken] into a strongly-typed [VpToken].
     *
     * @return the parsed [VpToken].
     * @throws IllegalArgumentException if [vpToken] is malformed or violates Section 8.1 encoding.
     */
    @Throws(IllegalArgumentException::class)
    fun parseVpToken(): VpToken = VpToken.fromJsonString(vpToken)

    override suspend fun verifyNonce(nonce: ByteString) {
        val vpNonce = Json.parseToJsonElementBounded(vpRequest)
            .jsonObject["nonce"]!!.jsonPrimitive.content
        if (nonce.toBase64Url() != vpNonce) {
            throw InvalidRequestException("Nonce mismatch")
        }
    }

    override suspend fun verify(
        atTime: Instant,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        delegation: DelegationPolicy?
    ): List<VerifiedPresentation> {
        val parsedVpToken = try {
            VpToken.fromJsonString(vpToken)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException(e.message ?: "Invalid vp_token", e)
        }
        val request = Json.parseToJsonElementBounded(vpRequest).jsonObject
        val hasEmptyTransactionData = (request["transaction_data"] as? JsonArray)?.isEmpty() == true
        if (request.containsKey("response_type") &&
            request.containsKey("response_mode") &&
            !hasEmptyTransactionData
        ) {
            val authRequest = AuthorizationRequest.fromJson(request)
            return parsedVpToken.verify(
                authorizationRequest = authRequest,
                sessionTranscript = mdocSessionTranscript,
                atTime = atTime,
                documentTypeRepository = documentTypeRepository,
                zkSystemRepository = zkSystemRepository,
                expectedAudience = expectedAudience,
                delegation = delegation,
            )
        }
        val clientMetadata = request["client_metadata"]?.let { elem ->
            val obj = elem as? JsonObject
                ?: throw IllegalArgumentException("'client_metadata' in request must be a JSON object")
            OpenID4VPClientMetadata.fromJson(obj)
        }
        val transactionDataMap = getTransactionData(request, documentTypeRepository)
        val nonce = request["nonce"]!!.jsonPrimitive.content
        val dcqlJson = request["dcql_query"]!!.jsonObject
        val queryData = QueryData.fromDcql(dcqlJson)
        val dcqlQuery = DcqlQuery.fromJson(dcqlJson)
        val responseMode = (request["response_mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val (derivedAudience, derivedAudiences) = when {
            expectedAudience != null -> expectedAudience to null
            responseMode != null && responseMode.startsWith("dc_api") -> {
                val expectedOrigins = request["expected_origins"] as? JsonArray
                if (!expectedOrigins.isNullOrEmpty()) {
                    val origins = expectedOrigins.map { elem ->
                        val prim = elem as? JsonPrimitive
                        require(prim != null && prim.isString && prim.content.isNotEmpty()) {
                            "Invalid entry in 'expected_origins'"
                        }
                        "origin:${prim.content}"
                    }.toSet()
                    null to origins
                } else {
                    // Unsigned dc_api requests have no expected_origins; never fall back to client_id.
                    null to null
                }
            }
            else -> {
                val clientId = (request["client_id"] as? JsonPrimitive)
                    ?.takeIf { it.isString && it.content.isNotEmpty() }?.content
                clientId to null
            }
        }
        return parsedVpToken.verifyInternal(
            now = atTime,
            sessionTranscript = mdocSessionTranscript,
            nonce = nonce,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            transactionDataMap = transactionDataMap,
            queryData = queryData.associateBy { it.id!! },
            expectedAudience = derivedAudience,
            dcqlQuery = dcqlQuery,
            vpFormatsSupported = clientMetadata?.vpFormatsSupported,
            expectedAudiences = derivedAudiences,
            delegation = delegation,
        )
    }

    companion object {
        private fun getTransactionData(
            request: JsonObject,
            documentTypeRepository: DocumentTypeRepository?
        ): Map<String, List<TransactionData<*>>> {
            val rawTxData = request["transaction_data"] ?: return emptyMap()
            val transactionData = rawTxData as? JsonArray
                ?: throw IllegalArgumentException("'transaction_data' must be a JSON array")
            if (transactionData.isEmpty()) {
                return emptyMap()
            }
            val repo = documentTypeRepository
                ?: throw IllegalArgumentException(
                    "documentTypeRepository is required when request contains transaction_data"
                )
            val encodedItems = transactionData.map { elem ->
                val prim = elem as? JsonPrimitive
                require(prim != null && prim.isString && prim.content.isNotEmpty()) {
                    "Each entry in 'transaction_data' must be a non-empty string"
                }
                prim.content
            }
            return repo.parseJsonTransactions(encodedItems)
        }
    }
}