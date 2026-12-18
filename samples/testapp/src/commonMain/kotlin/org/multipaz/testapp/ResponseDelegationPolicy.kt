package org.multipaz.testapp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.utopia.knowntypes.DelegateTransaction
import org.multipaz.verification.DelegationPolicy
import org.multipaz.verification.OpenID4VPPresentmentRecord
import org.multipaz.verification.PresentmentRecord

/** Acceptance policy derived from the verifier's request, never from the wallet's response. */
internal class ResponseDelegationPolicy private constructor(private val queries: Map<String, Query>) {
    private data class Query(val open: Boolean, val mandateCount: Int)

    val policy: DelegationPolicy? = if (queries.isEmpty()) null else DelegationPolicy(
        allowOpenDelegation = queries.values.any { it.open },
        allowMultipleDelegatePayloads = queries.values.any { it.mandateCount > 1 },
    )

    /**
     * Checks each response because the core delegation policy applies to the whole record.
     * @throws IllegalStateException if delegation differs from what this query requested.
     */
    @Throws(IllegalStateException::class)
    fun checkResponse(queryId: String?, delegation: VerifiedDelegatedSdJwt?) {
        val expected = queries[queryId]
        check((delegation != null) == (expected != null)) {
            "Unexpected delegation status for credential query '$queryId'"
        }
        if (delegation != null && expected != null) {
            check(delegation.delegations.size == 1) { "Expected one AP2 delegation hop for '$queryId'" }
            val mandates = delegation.finalDelegatePayloads
            check(mandates.size == expected.mandateCount && mandates.any { "cnf" in it } == expected.open) {
                "Unexpected delegation properties for credential query '$queryId'"
            }
        }
    }

    companion object {
        /**
         * Enables open, multi-mandate delegation only for requested AP2 transactions.
         * Other transports retain the default refusal of delegation.
         * @throws IllegalArgumentException if transaction data cannot be parsed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromRequest(
            record: PresentmentRecord,
            repository: DocumentTypeRepository?,
        ): ResponseDelegationPolicy {
            if (record !is OpenID4VPPresentmentRecord) return ResponseDelegationPolicy(emptyMap())
            val request = Json.parseToJsonElementBounded(record.vpRequest).jsonObject
            val data = request["transaction_data"] ?: return ResponseDelegationPolicy(emptyMap())
            val transactions = data as? JsonArray
                ?: throw IllegalArgumentException("'transaction_data' must be an array")
            if (transactions.isEmpty()) return ResponseDelegationPolicy(emptyMap())
            requireNotNull(repository) { "Document type repository is required for transaction data" }
            val byQuery = repository.parseJsonTransactions(transactions.map {
                (it as? JsonPrimitive)?.takeIf { value -> value.isString && value.content.isNotEmpty() }?.content
                    ?: throw IllegalArgumentException("'transaction_data' must contain non-empty strings")
            })
            val queries = buildMap {
                for ((id, items) in byQuery) {
                    val mandates = items.filter { it.type == DelegateTransaction }.flatMap {
                        (it.payload as DelegateTransaction.Payload).mandates
                    }
                    if (mandates.isNotEmpty()) {
                        put(id, Query(mandates.any { "cnf" in it.content }, mandates.size))
                    }
                }
            }
            return ResponseDelegationPolicy(queries)
        }
    }
}
