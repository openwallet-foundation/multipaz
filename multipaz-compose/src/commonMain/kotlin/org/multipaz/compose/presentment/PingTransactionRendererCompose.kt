package org.multipaz.compose.presentment

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.jetbrains.compose.resources.stringResource
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_ping_tx_also_approved
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_ping_tx_approved
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_ping_tx_blob
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_ping_tx_string
import org.multipaz.presentment.TransactionDataContext
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.PingTransaction

/**
 * The SDK's renderer for [PingTransaction] items.
 *
 * The consent prompt shows the string and the blob each ping round-trips, one row each. A wallet
 * registers it under the type's identifier:
 *
 * ```
 * transactionDataRendererRepository.addRenderer(
 *     PingTransaction.identifier,
 *     PingTransactionRendererCompose
 * )
 * ```
 */
object PingTransactionRendererCompose : TransactionDataRendererCompose(
    summary = { context -> PingSummary(context) },
)

/**
 * The pings in the consent prompt: the string and the blob of each, one row per value.
 */
@Composable
private fun PingSummary(context: TransactionDataContext) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        TransactionHeaderText(
            text = stringResource(
                if (context.hasClaims) {
                    Res.string.credential_presentment_ping_tx_also_approved
                } else {
                    Res.string.credential_presentment_ping_tx_approved
                }
            )
        )
        context.transactionData.forEach { item ->
            val payload = item.payload as PingTransaction.Payload
            payload.string?.let {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Start,
                    modifier = Modifier.fillMaxWidth().padding(4.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Info,
                        contentDescription = null
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(Res.string.credential_presentment_ping_tx_string, it),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
            payload.blob?.let {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Start,
                    modifier = Modifier.fillMaxWidth().padding(4.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Info,
                        contentDescription = null
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(
                            Res.string.credential_presentment_ping_tx_blob,
                            it.toByteArray().toBase64Url()
                        ),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }
    }
}
