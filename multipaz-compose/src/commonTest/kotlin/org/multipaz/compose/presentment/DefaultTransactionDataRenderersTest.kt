package org.multipaz.compose.presentment

import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.utopia.knowntypes.DelegateTransaction
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import kotlin.test.Test
import kotlin.test.assertIs
import kotlin.test.assertNotNull

class DefaultTransactionDataRenderersTest {

    @Test
    fun defaultRenderersCoverTheSdksOwnTransactionTypes() {
        // The consent prompt refuses a request whose transaction data has no renderer for the
        // toolkit in use, so the defaults must cover every type the SDK itself registers.
        val repository = TransactionDataRendererRepository().apply { addDefaultComposeRenderers() }
        for (identifier in listOf(
            DelegateTransaction.identifier,
            PaymentTransaction.identifier,
            PingTransaction.identifier,
            TextAcceptanceTransaction.identifier,
        )) {
            assertIs<TransactionDataRendererCompose>(repository.getRenderer(identifier))
        }
    }

    @Test
    fun acceptanceDefaultRenderersHaveDetailsPages() {
        // The acceptance checkbox lives on the details page, so a default renderer without one
        // would make every text acceptance request impossible to accept.
        val repository = TransactionDataRendererRepository().apply { addDefaultComposeRenderers() }
        for (identifier in listOf(TextAcceptanceTransaction.identifier, DelegateTransaction.identifier)) {
            val renderer = assertIs<TransactionDataRendererCompose>(repository.getRenderer(identifier))
            assertNotNull(renderer.details)
        }
    }
}
