import SwiftUI
import Multipaz

/// The SDK's renderer for `PingTransaction` items.
///
/// The consent prompt shows the string and the blob each ping round-trips, one row per value —
/// the same rows the Compose renderer draws, so a ping that carries only a blob is still shown,
/// never approved blind. The text is English, kept in step with the Compose renderer's localized
/// wording.
///
/// A wallet registers it under the type's identifier, or all the SDK's renderers at once with
/// `addDefaultSwiftUiRenderers()`:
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

/// The pings in the consent prompt: the string and the blob of each, one row per value.
private struct PingSummary: View {
    let context: TransactionDataContext

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(context.hasClaims ? "This test \"ping\" transaction will also be approved:" : "This test \"ping\" transaction will be approved:")
                .font(.headline)
            ForEach(Array(context.transactionData.enumerated()), id: \.offset) { _, item in
                if let payload = item.payload as? PingTransaction.Payload {
                    if let str = payload.string {
                        HStack(spacing: 8) {
                            Image(systemName: "info.circle")
                                .imageScale(.small)
                            Text("String: \(str)")
                                .font(.subheadline)
                        }
                    }
                    if let blob = payload.blob {
                        let byteArray = blob.toByteArray(startIndex: 0, endIndex: blob.size)
                        HStack(spacing: 8) {
                            Image(systemName: "info.circle")
                                .imageScale(.small)
                            Text("Blob: \(byteArray.toBase64Url())")
                                .font(.subheadline)
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
