import Foundation
import SwiftUI

/// A ``TransactionDataRendererSwiftUi`` for `TextAcceptanceTransaction`, the transaction type that
/// binds acceptance of an exact plain-text statement to a credential presentation.
///
/// Add it to a ``TransactionDataRendererRepository`` under the transaction type's identifier and
/// pass the repository to the consent prompt. The summary shows a short, verifier-provided
/// description and keeps the prompt's continue action blocked until the holder has opened the full
/// statement on the details page and ticked the acceptance box. The details page renders the text
/// verbatim and only enables the box after the holder has scrolled to the end.
///
/// The strings are looked up with `NSLocalizedString` under the same keys the Compose renderer in
/// `multipaz-compose` uses, so an application can localize them by providing a strings table with
/// those keys; the values here are the English defaults.
public final class TextAcceptanceTransactionRendererSwiftUi: TransactionDataRendererSwiftUi {
    public init() {
        super.init(
            summary: { context in AnyView(TextAcceptanceSummary(context: context)) },
            details: { context in AnyView(TextAcceptanceDetails(context: context)) }
        )
    }
}

private func textAcceptanceApprovedText() -> String {
    NSLocalizedString(
        "credential_presentment_text_acceptance_tx_approved",
        value: "By continuing with this transaction you agree to the following:",
        comment: "Header above a text acceptance statement the holder is asked to accept"
    )
}

private struct TextAcceptanceSummary: View {
    let context: TransactionDataContext

    var body: some View {
        let payloads = context.transactionData.compactMap {
            $0.payload as? TextAcceptanceTransaction.Payload
        }
        let accepted = (context.userInput as? TextAcceptanceTransaction.UserInput)?.accepted == true
        VStack(alignment: .leading, spacing: 6) {
            Text(textAcceptanceApprovedText())
                .font(.headline)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
            // Show every statement's summary. The details page always has the full text.
            ForEach(payloads.indices, id: \.self) { index in
                Text(payloads[index].summary)
                    .font(.subheadline)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !accepted {
                Text(NSLocalizedString(
                    "credential_presentment_text_acceptance_tx_review_hint",
                    value: "Open the full agreement and accept it before continuing.",
                    comment: "Hint telling the holder to open and accept the full statement"
                ))
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, context.hasClaims ? 12 : 0)
    }
}

private struct TextAcceptanceDetails: View {
    let context: TransactionDataContext
    // Latch reaching the end: scrolling up slightly after reading the statement must not disable
    // the acceptance box again while it is still visible.
    @State private var hasReachedBottom = false

    var body: some View {
        let payloads = context.transactionData.compactMap {
            $0.payload as? TextAcceptanceTransaction.Payload
        }
        let accepted = (context.userInput as? TextAcceptanceTransaction.UserInput)?.accepted == true
        let canAccept = hasReachedBottom || accepted
        VStack(alignment: .leading, spacing: 12) {
            Text(textAcceptanceApprovedText())
                .font(.headline)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
            // Every statement is rendered verbatim as plain text: no markup is interpreted,
            // no truncation, and no mutation after the holder begins confirming.
            ForEach(payloads.indices, id: \.self) { index in
                let payload = payloads[index]
                if index > 0 {
                    Divider()
                }
                Text(payload.text)
                    .font(.subheadline)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            Toggle(isOn: Binding(
                get: { accepted },
                set: { checked in
                    context.onUserInputChanged(TextAcceptanceTransaction.UserInput(accepted: checked))
                }
            )) {
                Text(NSLocalizedString(
                    "credential_presentment_text_acceptance_tx_accept_checkbox",
                    value: "I have read and agree to the terms above.",
                    comment: "Label of the acceptance checkbox on the details page"
                ))
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .disabled(!canAccept)
            if !canAccept {
                Text(NSLocalizedString(
                    "credential_presentment_text_acceptance_tx_scroll_hint",
                    value: "Scroll to the end of the agreement to accept it.",
                    comment: "Hint explaining why the acceptance checkbox is disabled"
                ))
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .onAppear {
            if context.isScrolledToBottom {
                hasReachedBottom = true
            }
        }
        .onChange(of: context.isScrolledToBottom) {
            if context.isScrolledToBottom {
                hasReachedBottom = true
            }
        }
    }
}
