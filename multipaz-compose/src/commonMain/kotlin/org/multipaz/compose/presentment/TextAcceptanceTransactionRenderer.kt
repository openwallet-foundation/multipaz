package org.multipaz.compose.presentment

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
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
    // Latch reaching the end: scrolling up slightly after reading the statement must not disable
    // the acceptance box again while it is still visible.
    var hasReachedBottom by remember { mutableStateOf(context.isScrolledToBottom) }
    LaunchedEffect(context.isScrolledToBottom) {
        if (context.isScrolledToBottom) {
            hasReachedBottom = true
        }
    }
    val canAccept = hasReachedBottom || accepted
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
        HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .toggleable(
                    value = accepted,
                    enabled = canAccept,
                    role = Role.Checkbox,
                    onValueChange = { checked ->
                        context.onUserInputChanged(TextAcceptanceTransaction.UserInput(checked))
                    },
                )
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(
                checked = accepted,
                enabled = canAccept,
                onCheckedChange = null,
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = stringResource(Res.string.credential_presentment_text_acceptance_tx_accept_checkbox),
                style = MaterialTheme.typography.bodyLarge,
            )
        }
        if (!canAccept) {
            Text(
                text = stringResource(Res.string.credential_presentment_text_acceptance_tx_scroll_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
