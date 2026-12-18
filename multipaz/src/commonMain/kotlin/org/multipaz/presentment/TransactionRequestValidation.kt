package org.multipaz.presentment

import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.checkTransactionsPresentable

/**
 * Validates the transaction data of a request, before any consent is shown, with
 * [TransactionType.validateTransactionRequest].
 *
 * Each type is given the items of its own that target one credential query, once. A request in
 * which more than one transaction type [TransactionType.delegates] is refused: several items of
 * the one type are answered together, by one Delegated SD-JWT, but two types would each ask for
 * their own.
 *
 * A request carrying more than one item of a type that
 * [TransactionType.requiresUserAcceptance] is also refused here, before the holder is asked to
 * accept. The prompt records acceptance once per type and cannot record separate approvals
 * for those items. A type that [TransactionType.delegates] is the
 * exception — all of its items are answered together by one Delegated SD-JWT, and the holder
 * accepts the permission as a whole — and [checkTransactionsPresentable] keeps these checks at
 * signing time as defense in depth.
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
    val byType = items.groupBy { it.type }
    for ((type, typeItems) in byType) {
        require(!type.requiresUserAcceptance || type.delegates || typeItems.size == 1) {
            "At most one transaction '${type.identifier}' may require the holder to accept it"
        }
    }
    val validated = byType.mapValues { (type, typeItems) ->
        @Suppress("UNCHECKED_CAST")
        val returned = (type as TransactionType<Any>).validateTransactionRequest(
            typeItems as List<TransactionData<Any>>
        )
        // Not just one item of the type per item given: the same one, in order, or the hash the
        // response carries would be made from transaction data the request never held.
        require(returned.size == typeItems.size && returned.indices.all { index ->
            val returnedItem = returned[index]
            val givenItem = typeItems[index]
            returnedItem.type == type &&
                returnedItem.rawBytes == givenItem.rawBytes &&
                returnedItem.protocol == givenItem.protocol &&
                returnedItem.hashAlgorithms == givenItem.hashAlgorithms
        }) {
            "Transaction type '${type.identifier}' must return its own items, unchanged, one " +
                "for each it was given"
        }
        returned.iterator()
    }
    items.map { validated.getValue(it.type).next() }
}

/**
 * [validateTransactionRequests] for the transaction data of one credential, as in an
 * ISO/IEC 18013-5 `DocRequest`.
 *
 * @throws IllegalStateException if the request is refused. `DeviceRequest.execute()` declares
 * this, where it is called, and not `IllegalArgumentException`, so the refusal crosses to Swift
 * as the one a caller can catch.
 */
internal suspend fun validatedTransactions(
    transactionData: List<TransactionData<*>>
): List<TransactionData<*>> = try {
    validateTransactionRequests(mapOf("" to transactionData)).getValue("")
} catch (err: IllegalArgumentException) {
    throw IllegalStateException("Problem processing transaction(s)", err)
}
