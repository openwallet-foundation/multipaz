package org.multipaz.tools.frontend.wallet

import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.prompt.TransactionDataRenderer
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction

/**
 * Marker [TransactionDataRenderer] indicating that the native React consent modal handles
 * rendering and user interaction for the corresponding [org.multipaz.documenttype.TransactionType].
 */
class WebWalletReactTransactionRenderer(
    val transactionTypeIdentifier: String,
) : TransactionDataRenderer()

/**
 * Builds the [TransactionDataRendererRepository] registering every transaction type rendered by
 * the Web Wallet consent modal ([PaymentTransaction], [TextAcceptanceTransaction], and
 * [PingTransaction]).
 *
 * Any unknown transaction type remains unregistered so [org.multipaz.presentment.SimplePresentmentSource]
 * fails closed with [org.multipaz.prompt.TransactionDataRendererNotAvailableException].
 */
fun createWalletTransactionDataRendererRepository(): TransactionDataRendererRepository =
    TransactionDataRendererRepository().apply {
        addRenderer(
            PaymentTransaction.identifier,
            WebWalletReactTransactionRenderer(PaymentTransaction.identifier),
        )
        addRenderer(
            TextAcceptanceTransaction.identifier,
            WebWalletReactTransactionRenderer(TextAcceptanceTransaction.identifier),
        )
        addRenderer(
            PingTransaction.identifier,
            WebWalletReactTransactionRenderer(PingTransaction.identifier),
        )
    }
