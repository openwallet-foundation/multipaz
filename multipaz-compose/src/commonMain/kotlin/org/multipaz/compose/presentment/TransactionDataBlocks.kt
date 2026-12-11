package org.multipaz.compose.presentment

import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.TransactionData
import org.multipaz.prompt.TransactionDataRendererRepository

/** One block of transaction data in the consent prompt: all items of one type, drawn by its renderer. */
internal sealed interface TransactionDataBlock {
    /** All items of a transaction type the application has a [TransactionDataRendererCompose] for, drawn together. */
    data class Wallet(
        val identifier: String,
        val items: List<TransactionData<*>>,
        val renderer: TransactionDataRendererCompose,
    ) : TransactionDataBlock
}

/**
 * Splits the transaction data of a credential into the blocks the consent prompt draws.
 *
 * Every item of a transaction type with a [TransactionDataRendererCompose] in the repository is
 * drawn together, in the place of the first of them. A type with no usable renderer never reaches
 * here: the consent prompt refuses the request before it is shown, see
 * `checkMissingTransactionDataRenderer()`. Renderers made for another UI toolkit are ignored.
 *
 * A type that requires user acceptance (see
 * [org.multipaz.documenttype.TransactionType.requiresUserAcceptance]) is additionally gated when
 * signing: the prompt keeps its continue action disabled until the collected input accepts it,
 * and the library refuses to generate a response without it, see
 * [org.multipaz.documenttype.checkTransactionsPresentable].
 *
 * @param transactionData the transaction data items of one credential, in request order.
 * @param transactionDataRendererRepository the repository to look up renderers in, or `null` for none.
 * @return the blocks, in the order to draw them.
 */
internal fun transactionDataBlocks(
    transactionData: List<TransactionData<*>>,
    transactionDataRendererRepository: TransactionDataRendererRepository?,
): List<TransactionDataBlock> {
    val renderers = mutableMapOf<String, TransactionDataRendererCompose?>()
    val blocks = mutableListOf<TransactionDataBlock>()
    for (item in transactionData) {
        val identifier = item.type.identifier
        val isFirstOfType = identifier !in renderers
        val renderer = renderers.getOrPut(identifier) {
            transactionDataRendererRepository?.getRenderer(identifier) as? TransactionDataRendererCompose
        }
        // The consent prompt refuses transaction data without a usable renderer before it is shown:
        // reaching here without one is a bug in the prompt, so fail loudly instead of drawing nothing.
        checkNotNull(renderer) {
            "No usable renderer for transaction type '$identifier', which the prompt should have refused"
        }
        if (isFirstOfType) {
            blocks.add(
                TransactionDataBlock.Wallet(
                    identifier = identifier,
                    items = transactionData.filter { it.type.identifier == identifier },
                    renderer = renderer,
                )
            )
        }
    }
    return blocks
}

/**
 * Determines whether the consent prompt may continue for a selection, using the same fail-closed
 * rule the library enforces when it generates the response: a transaction that requires user
 * acceptance blocks continuing until the collected input accepts it.
 *
 * @param matches the selected credential matches.
 * @param transactionUserInput the input the user has given, keyed by match and transaction type
 * identifier.
 */
internal fun transactionsAllowContinue(
    matches: Collection<PresentmentCredentialMatch>,
    transactionUserInput: Map<PresentmentCredentialMatch, Map<String, TransactionUserInput>>,
): Boolean = matches.all { match ->
    match.transactionData.all { transactionData ->
        transactionData.type.isPresentationAllowed(
            transactionUserInput[match]?.get(transactionData.type.identifier)
        )
    }
}
