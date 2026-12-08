package org.multipaz.compose.presentment

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Payment
import androidx.compose.material.icons.outlined.Storefront
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.jetbrains.compose.resources.stringResource
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_add_tip
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_also_approved
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_amount
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_amount_with_tip
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_approved
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_no_tip
import org.multipaz.multipaz_compose.generated.resources.credential_presentment_payment_tx_payee
import org.multipaz.presentment.TransactionDataContext
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.round

/**
 * The SDK's renderer for [PaymentTransaction] items.
 *
 * The consent prompt shows, for every payment, the payee's name and the amount, one row each, and
 * the tip to add when the payee asks for one: the essentials the person reads to decide. Nothing
 * else of the payload is drawn — not the payee's other fields, nor the recurrence, mandate or
 * execution details — and there is no details page: an application that wants any of those on
 * one, or another look, registers its own [TransactionDataRendererCompose] for
 * [PaymentTransaction.identifier] instead.
 *
 * A wallet registers it under the type's identifier, or all the SDK's renderers at once with
 * [addDefaultComposeRenderers]:
 *
 * ```
 * transactionDataRendererRepository.addRenderer(
 *     PaymentTransaction.identifier,
 *     PaymentTransactionRendererCompose
 * )
 * ```
 */
object PaymentTransactionRendererCompose : TransactionDataRendererCompose(
    summary = { context -> PaymentSummary(context) },
)

/**
 * The payments in the consent prompt: the payee and the amount of each, one row per payment,
 * and the tip chips when one of them asks for a tip.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PaymentSummary(context: TransactionDataContext) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        TransactionHeaderText(
            text = stringResource(
                if (context.hasClaims) {
                    Res.string.credential_presentment_payment_tx_also_approved
                } else {
                    Res.string.credential_presentment_payment_tx_approved
                }
            )
        )
        val tipPercent = (context.userInput as? PaymentTransaction.UserInput)?.tipPercent ?: 0.0
        context.transactionData.forEach { item ->
            val payload = item.payload as PaymentTransaction.Payload
            if (payload.payee.name.isNotEmpty()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Start,
                    modifier = Modifier.fillMaxWidth().padding(4.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Storefront,
                        contentDescription = null
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(
                            Res.string.credential_presentment_payment_tx_payee,
                            payload.payee.name
                        ),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
            val amountText = if (payload.tipRequested == true && tipPercent > 0.0) {
                val tipAmount = ceil(payload.amount * tipPercent) / 100.0
                val totalAmount = payload.amount + tipAmount
                stringResource(
                    Res.string.credential_presentment_payment_tx_amount_with_tip,
                    formatAmount(totalAmount),
                    payload.currency,
                    formatAmount(tipAmount),
                    payload.currency
                )
            } else {
                stringResource(
                    Res.string.credential_presentment_payment_tx_amount,
                    formatAmount(payload.amount),
                    payload.currency
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Start,
                modifier = Modifier.fillMaxWidth().padding(4.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Payment,
                    contentDescription = null
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = amountText,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
            if (payload.tipRequested == true) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp),
                    text = stringResource(Res.string.credential_presentment_payment_tx_add_tip),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    tipOptions.forEach { (percent, label) ->
                        val isSelected = (tipPercent == percent)
                        val chipLabel = label
                            ?: stringResource(Res.string.credential_presentment_payment_tx_no_tip)
                        FilterChip(
                            selected = isSelected,
                            onClick = {
                                context.onUserInputChanged(PaymentTransaction.UserInput(percent))
                            },
                            label = {
                                Text(
                                    text = chipLabel,
                                    style = MaterialTheme.typography.labelLarge,
                                )
                            }
                        )
                    }
                }
            }
        }
    }
}

private val tipOptions: List<Pair<Double, String?>> = listOf(
    0.0 to null,
    10.0 to "10%",
    15.0 to "15%",
    20.0 to "20%",
    25.0 to "25%"
)

private fun formatAmount(amount: Double): String {
    val roundedCents = round(amount * 100.0).toLong()
    val dollars = roundedCents / 100
    val cents = abs(roundedCents % 100)
    return "$dollars.${cents.toString().padStart(2, '0')}"
}
