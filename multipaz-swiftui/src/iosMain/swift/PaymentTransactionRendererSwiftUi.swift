import SwiftUI
import Multipaz

/// The SDK's renderer for `PaymentTransaction` items.
///
/// The consent prompt shows, for every payment, the payee's name and the amount, one row each, and
/// the tip to add when the payee asks for one: the essentials the person reads to decide. Nothing
/// else of the payload is drawn — not the payee's other fields, nor the recurrence, mandate or
/// execution details — and there is no details page: an application that wants any of those on
/// one, or another look, registers its own ``TransactionDataRendererSwiftUi`` for
/// `PaymentTransaction.shared.identifier` instead. The text is English, kept in step with the
/// Compose renderer's localized wording.
///
/// A wallet registers it under the type's identifier, or all the SDK's renderers at once with
/// `addDefaultSwiftUiRenderers()`:
///
/// ```swift
/// transactionDataRendererRepository.addRenderer(
///     identifier: PaymentTransaction.shared.identifier,
///     renderer: PaymentTransactionRendererSwiftUi()
/// )
/// ```
public final class PaymentTransactionRendererSwiftUi: TransactionDataRendererSwiftUi {
    public init() {
        super.init(
            summary: { context in AnyView(PaymentSummary(context: context)) }
        )
    }
}

private struct TipOption {
    let percent: Double
    let label: String
}

private let tipOptions = [
    TipOption(percent: 0.0, label: "No tip"),
    TipOption(percent: 10.0, label: "10%"),
    TipOption(percent: 15.0, label: "15%"),
    TipOption(percent: 20.0, label: "20%"),
    TipOption(percent: 25.0, label: "25%"),
]

/// Formats as Compose's renderer does: cents rounded half away from zero, not banker's rounding.
private func formatAmount(_ amount: Double) -> String {
    let roundedCents = Int64((amount * 100.0).rounded())
    let dollars = roundedCents / 100
    let cents = abs(roundedCents % 100)
    return String(format: "%lld.%02lld", dollars, cents)
}

private func selectedTipPercent(_ context: TransactionDataContext) -> Double {
    (context.userInput as? PaymentTransaction.UserInput)?.tipPercent ?? 0.0
}

private func tipAmount(_ payload: PaymentTransaction.Payload, tipPercent: Double) -> Double {
    payload.tipRequested?.boolValue == true ? ceil(payload.amount * tipPercent) / 100.0 : 0.0
}

/// The payments in the consent prompt: the payee and the amount of each, one row per payment, and
/// the tip picker when one of them asks for a tip — the same rows the Compose renderer draws.
private struct PaymentSummary: View {
    let context: TransactionDataContext

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(context.hasClaims ? "This payment will also be approved:" : "This payment will be approved:")
                .font(.headline)
            ForEach(Array(context.transactionData.enumerated()), id: \.offset) { _, item in
                if let payload = item.payload as? PaymentTransaction.Payload {
                    let tipPercent = selectedTipPercent(context)
                    let tip = tipAmount(payload, tipPercent: tipPercent)
                    VStack(alignment: .leading, spacing: 4) {
                        // The Compose renderer shows the payee row only when the payee is named.
                        if !payload.payee.name.isEmpty {
                            HStack(spacing: 8) {
                                Image(systemName: "storefront")
                                    .imageScale(.small)
                                Text(verbatim: "Payee: \(payload.payee.name)")
                                    .font(.subheadline)
                            }
                        }
                        let amountText: String = {
                            if payload.tipRequested?.boolValue == true && tipPercent > 0.0 {
                                return "Amount: \(formatAmount(payload.amount + tip)) " +
                                    "\(payload.currency) (tip: \(formatAmount(tip)) \(payload.currency))"
                            } else {
                                return "Amount: \(formatAmount(payload.amount)) \(payload.currency)"
                            }
                        }()
                        HStack(spacing: 8) {
                            Image(systemName: "creditcard")
                                .imageScale(.small)
                            Text(verbatim: amountText)
                                .font(.subheadline)
                        }
                        if payload.tipRequested?.boolValue == true {
                            Text("Add tip")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                            Picker("Tip", selection: Binding(
                                get: { tipPercent },
                                set: { percent in
                                    context.onUserInputChanged(
                                        PaymentTransaction.UserInput(tipPercent: percent)
                                    )
                                }
                            )) {
                                ForEach(tipOptions, id: \.percent) { option in
                                    Text(option.label).tag(option.percent)
                                }
                            }
                            .pickerStyle(.segmented)
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
