package org.multipaz.presentment

import org.multipaz.documenttype.TransactionType

/**
 * Validates the transaction data of a request, before any consent is shown, with
 * [TransactionType.validateTransactionRequest].
 *
 * Each type is given the items of its own that target one credential query, once. A request in
 * which more than one transaction type [TransactionType.delegates] is refused: several items of
 * the one type are answered together, by one Delegated SD-JWT, but two types would each ask for
 * their own.
 *
 * @param transactionDataMap maps credential id in the query to its transaction data.
 * @return [transactionDataMap] with each item replaced by the one its type returned, in order.
 * @throws IllegalArgumentException if the request is refused.
 */
internal suspend fun validateTransactionRequests(
    transactionDataMap: Map<String, List<TransactionData<*>>>
): Map<String, List<TransactionData<*>>> = transactionDataMap.mapValues { (_, items) ->
    require(items.filter { it.type.delegates }.map { it.type }.distinct().size <= 1) {
        "At most one transaction type may request a delegation"
    }
    val validated = items.groupBy { it.type }.mapValues { (type, typeItems) ->
        @Suppress("UNCHECKED_CAST")
        val returned = (type as TransactionType<Any>).validateTransactionRequest(
            typeItems as List<TransactionData<Any>>
        )
        require(returned.size == typeItems.size && returned.all { it.type == type }) {
            "Transaction type '${type.identifier}' must return one item of its own for each it was given"
        }
        returned.iterator()
    }
    items.map { validated.getValue(it.type).next() }
}

/**
 * [validateTransactionRequests] for the transaction data of one credential, as in an
 * ISO/IEC 18013-5 `DocRequest`.
 */
internal suspend fun validatedTransactions(
    transactionData: List<TransactionData<*>>
): List<TransactionData<*>> = validateTransactionRequests(mapOf("" to transactionData)).getValue("")
