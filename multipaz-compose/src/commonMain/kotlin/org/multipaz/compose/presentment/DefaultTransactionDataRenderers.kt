package org.multipaz.compose.presentment

import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.utopia.knowntypes.PingTransaction

/**
 * Adds this toolkit's renderers for the SDK's own transaction types to [repository] — currently
 * [PaymentTransactionRendererCompose] for [PaymentTransaction] and
 * [PingTransactionRendererCompose] for [PingTransaction].
 *
 * Called once, where the wallet creates its presentment source. A transaction type with no
 * renderer in the repository is refused, so a wallet upgrading the SDK should call this to keep
 * approving the SDK's own types; types the wallet defines itself still need the wallet's own
 * renderers.
 */
fun TransactionDataRendererRepository.addDefaultComposeRenderers() {
    addRenderer(PaymentTransaction.identifier, PaymentTransactionRendererCompose)
    addRenderer(PingTransaction.identifier, PingTransactionRendererCompose)
}
