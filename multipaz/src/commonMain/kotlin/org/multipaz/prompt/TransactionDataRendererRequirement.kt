package org.multipaz.prompt

import org.multipaz.presentment.TransactionData

/**
 * Checks which transaction type in [transactionData] has no renderer the prompt can draw.
 *
 * A consent prompt asks this with what its own toolkit can use, so a renderer made for another
 * toolkit counts as none.
 *
 * @param transactionData the transaction data to be shown, in request order.
 * @param repository the repository the prompt looks renderers up in, or `null` if it was given none.
 * @param isUsable whether a renderer found for a type is one the prompt can draw. Has no default:
 *   the caller states what its toolkit can draw, so the check is never skipped by omission.
 * @return the identifier of the first type with no usable renderer, or `null` when every type has one.
 */
fun checkMissingTransactionDataRenderer(
    transactionData: List<TransactionData<*>>,
    repository: TransactionDataRendererRepository?,
    isUsable: (TransactionDataRenderer) -> Boolean,
): String? = transactionData
    .map { it.type }
    .map { it.identifier }
    .distinct()
    .firstOrNull { identifier -> repository?.getRenderer(identifier)?.let(isUsable) != true }
