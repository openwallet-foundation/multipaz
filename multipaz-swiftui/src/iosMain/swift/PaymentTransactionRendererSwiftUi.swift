import SwiftUI
import Multipaz

/// The SDK's renderer for `PaymentTransaction` items.
///
/// The consent prompt shows the payee and the amount, and the tip to add when the payee asks for
/// one: what the person has to read to approve the payment. It draws no details page; an
/// application that wants the other fields on one, or another look, registers its own
/// ``TransactionDataRendererSwiftUi`` for `PaymentTransaction.shared.identifier` instead. The text
/// is English, kept in step with the Compose renderer's localized wording.
///
/// A wallet registers it under the type's identifier:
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
]

private func formatPaymentAmount(_ amount: Double) -> String {
    String(format: "%.2f", amount)
}

private func selectedTipPercent(_ context: TransactionDataContext) -> Double {
    (context.userInput as? PaymentTransaction.UserInput)?.tipPercent ?? 0.0
}

private func tipAmount(_ payload: PaymentTransaction.Payload, tipPercent: Double) -> Double {
    payload.tipRequested?.boolValue == true ? ceil(payload.amount * tipPercent) / 100.0 : 0.0
}

/// The payments in the consent prompt: the amount and the payee of each, and the tip chips when
/// one of them asks for a tip.
private struct PaymentSummary: View {
    let context: TransactionDataContext

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(context.hasClaims ? "Payment also approved" : "Payment approved")
                .font(.headline)
            ForEach(Array(context.transactionData.enumerated()), id: \.offset) { _, item in
                if let payload = item.payload as? PaymentTransaction.Payload {
                    let tipPercent = selectedTipPercent(context)
                    let total = payload.amount + tipAmount(payload, tipPercent: tipPercent)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Pay \(formatPaymentAmount(total)) \(payload.currency)")
                            .font(.title3.bold())
                        Text("to \(payload.payee.name)")
                            .foregroundStyle(.secondary)
                        if payload.tipRequested?.boolValue == true {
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
