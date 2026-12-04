import SwiftUI
import Multipaz

/// The SDK's renderer for `PingTransaction` items.
///
/// The consent prompt shows the string each ping round-trips, one row per value. It does not draw
/// the blob: the Compose renderer shows its base64url, and an application that needs it in
/// SwiftUI registers its own ``TransactionDataRendererSwiftUi`` for
/// `PingTransaction.shared.identifier` instead. The text is English, kept in step with the Compose
/// renderer's localized wording.
///
/// A wallet registers it under the type's identifier:
///
/// ```swift
/// transactionDataRendererRepository.addRenderer(
///     identifier: PingTransaction.shared.identifier,
///     renderer: PingTransactionRendererSwiftUi()
/// )
/// ```
public final class PingTransactionRendererSwiftUi: TransactionDataRendererSwiftUi {
    public init() {
        super.init(
            summary: { context in AnyView(PingSummary(context: context)) }
        )
    }
}

/// The pings in the consent prompt: the string of each, one row per value.
private struct PingSummary: View {
    let context: TransactionDataContext

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(context.hasClaims ? "Ping also approved" : "Ping approved")
                .font(.headline)
            ForEach(Array(context.transactionData.enumerated()), id: \.offset) { _, item in
                if let payload = item.payload as? PingTransaction.Payload {
                    if let string = payload.string {
                        Label {
                            Text(verbatim: string)
                                .font(.subheadline)
                                .fixedSize(horizontal: false, vertical: true)
                        } icon: {
                            Image(systemName: "info")
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
