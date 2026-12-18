package org.multipaz

import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.utopia.knowntypes.DelegateTransaction
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentRequest
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.TransactionData
import org.multipaz.request.RequesterIdentity
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.verification.VerifierIdentity
import kotlin.coroutines.cancellation.CancellationException

/**
 * Helper utilities bridged to Swift for building [PresentmentData] in `ConsentPromptScreen`.
 */
object ConsentPromptHelper {
    /**
     * Evaluates [dcqlString] against [source] and builds a matching [PresentmentData] with an
     * attached [PresentmentRequest.OpenID4VP].
     *
     * @param dcqlString JSON string representing the DCQL query.
     * @param origin requester web origin.
     * @param nonce OpenID4VP nonce parameter.
     * @param source the [PresentmentSource] providing credentials.
     * @param transactionDataMap list of transaction data for each queried document by query id.
     * @param requesterIdentities identities presented by the verifier in signed requests.
     * @param verifierIdentities signing identities (`emptyList()` for unsigned, 1 for compact
     *   JWS, or multiple for JWS JSON Serialization).
     * @return the evaluated [PresentmentData] with [PresentmentRequest.OpenID4VP] attached.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun buildOpenId4VpPresentmentData(
        dcqlString: String,
        origin: String,
        nonce: String,
        source: PresentmentSource,
        transactionDataMap: Map<String, List<TransactionData<*>>> = emptyMap(),
        requesterIdentities: List<RequesterIdentity> = emptyList(),
        verifierIdentities: List<VerifierIdentity> = emptyList(),
    ): PresentmentData {
        val query = DcqlQuery.fromJsonString(dcql = dcqlString)
        val rawData = query.execute(
            presentmentSource = source,
            transactionDataMap = validateDelegateTransactions(transactionDataMap),
            requesterIdentities = requesterIdentities,
        )
        val generatedRequest = OpenID4VP.generateRequest(
            origin = origin,
            nonce = nonce,
            responseEncryptionKey = null,
            verifierIdentities = verifierIdentities,
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = query.toJson(),
        )
        val presentmentRequest = when {
            verifierIdentities.isEmpty() -> PresentmentRequest.OpenID4VP(
                request = generatedRequest,
                requestJwt = null,
            )
            verifierIdentities.size == 1 -> {
                val compactJwt = generatedRequest["request"]!!.jsonPrimitive.content
                val decodedClaims = JsonWebSignature.getInfo(compactJwt).claimsSet
                PresentmentRequest.OpenID4VP(
                    request = decodedClaims,
                    requestJwt = compactJwt,
                )
            }
            else -> {
                val jwsJson = Json.encodeToString(JsonObject.serializer(), generatedRequest)
                val decodedClaims = Json.decodeFromStringBounded(
                    JsonObject.serializer(),
                    generatedRequest["payload"]!!.jsonPrimitive.content.fromBase64Url().decodeToString(),
                )
                PresentmentRequest.OpenID4VP(
                    request = decodedClaims,
                    requestJwt = jwsJson,
                )
            }
        }
        return rawData.copy(request = presentmentRequest)
    }
}


/** Validates one AP2 group per demo credential query and preserves the order of all items. */
internal suspend fun validateDelegateTransactions(
    transactionDataMap: Map<String, List<TransactionData<*>>>,
): Map<String, List<TransactionData<*>>> = transactionDataMap.mapValues { (_, items) ->
    @Suppress("UNCHECKED_CAST")
    val delegateItems = items.filter { it.type == DelegateTransaction }
        as List<TransactionData<DelegateTransaction.Payload>>
    val validated = DelegateTransaction.validateTransactionRequest(delegateItems).iterator()
    items.map { if (it.type == DelegateTransaction) validated.next() else it }
}
