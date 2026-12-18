package org.multipaz.compose.presentment

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.selection.DisableSelection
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.multipaz.presentment.TransactionDataContext

/** Acceptance control shared by transaction details pages; reaching the end stays latched. */
@Composable
internal fun TransactionAcceptanceControl(
    context: TransactionDataContext,
    accepted: Boolean,
    label: String,
    scrollHint: String,
    spacing: Dp = 12.dp,
    onAcceptedChanged: (Boolean) -> Unit,
) {
    var hasReachedBottom by remember(context.transactionData) { mutableStateOf(context.isScrolledToBottom) }
    LaunchedEffect(context.transactionData, context.isScrolledToBottom) {
        if (context.isScrolledToBottom) hasReachedBottom = true
    }
    val canAccept = hasReachedBottom || accepted
    Column(verticalArrangement = Arrangement.spacedBy(spacing)) {
        HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth()
                    .toggleable(
                        value = accepted,
                        enabled = canAccept,
                        role = Role.Checkbox,
                        onValueChange = onAcceptedChanged,
                    )
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(checked = accepted, enabled = canAccept, onCheckedChange = null)
                Spacer(modifier = Modifier.width(8.dp))
                Text(text = label, style = MaterialTheme.typography.bodyLarge)
            }
        }
        DisableSelection {
            Text(
                text = scrollHint,
                modifier = if (canAccept) Modifier.alpha(0f).clearAndSetSemantics {} else Modifier,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
