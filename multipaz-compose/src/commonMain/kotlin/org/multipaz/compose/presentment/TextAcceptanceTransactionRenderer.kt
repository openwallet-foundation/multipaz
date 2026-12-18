package org.multipaz.compose.presentment

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.jetbrains.compose.resources.stringResource
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_text_acceptance_tx_accept_checkbox
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_text_acceptance_tx_approved
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_text_acceptance_tx_review_hint
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_text_acceptance_tx_scroll_hint
import org.multipaz.presentment.TransactionDataContext
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction

/**
 * The consent prompt's renderer for [TextAcceptanceTransaction].
 *
 * The summary shows a short, verifier-provided description and keeps the prompt's continue action
 * disabled until the holder has read the full statement on the details page and checked the
 * acceptance box. Long statements are never truncated on the details page; the acceptance box sits
 * after the full text, so the holder has to scroll through the statement before confirming it.
 */
object TextAcceptanceTransactionRendererCompose : TransactionDataRendererCompose(
    summary = { context -> TextAcceptanceSummary(context) },
    details = { context -> TextAcceptanceDetails(context) },
)

@Composable
private fun TextAcceptanceSummary(context: TransactionDataContext) {
    val payloads = context.transactionData.map {
        it.payload as TextAcceptanceTransaction.Payload
    }
    val accepted = (context.userInput as? TextAcceptanceTransaction.UserInput)?.accepted == true
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        TransactionHeaderText(
            text = stringResource(Res.string.credential_presentment_text_acceptance_tx_approved)
        )
        for (payload in payloads) {
            Text(
                text = payload.summary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        if (!accepted) {
            Text(
                text = stringResource(Res.string.credential_presentment_text_acceptance_tx_review_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun TextAcceptanceDetails(context: TransactionDataContext) {
    val payloads = context.transactionData.map {
        it.payload as TextAcceptanceTransaction.Payload
    }
    val accepted = (context.userInput as? TextAcceptanceTransaction.UserInput)?.accepted == true
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TransactionHeaderText(
            text = stringResource(Res.string.credential_presentment_text_acceptance_tx_approved)
        )
        // Every statement is rendered verbatim as plain text: no markup is interpreted, no
        // truncation, and no mutation after the holder begins confirming.
        for ((index, payload) in payloads.withIndex()) {
            if (index > 0) {
                HorizontalDivider()
            }
            Text(
                text = payload.text,
                style = MaterialTheme.typography.bodyLarge,
            )
        }
        TransactionAcceptanceControl(
            context = context,
            accepted = accepted,
            label = stringResource(Res.string.credential_presentment_text_acceptance_tx_accept_checkbox),
            scrollHint = stringResource(Res.string.credential_presentment_text_acceptance_tx_scroll_hint),
        ) { checked ->
            context.onUserInputChanged(TextAcceptanceTransaction.UserInput(checked))
        }
    }
}
