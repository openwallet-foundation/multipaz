import SwiftUI

/// A ``TransactionDataRenderer`` drawn with SwiftUI.
///
/// Add it to a ``TransactionDataRendererRepository`` under the transaction type's identifier and pass
/// the repository to `promptModelRequestConsent()`, or to ``Consent`` or ``RequestAuthorizationView``
/// when showing those directly.
///
/// The same rules apply as for `TransactionDataRendererCompose`: payload strings come from the relying
/// party and must be shown as plain text, a merchant that differs from the requester must be shown,
/// and everything signed must be reachable on the details page. See `TransactionDataContext`.
///
/// Both views draw all items of one transaction type for a credential, given in the
/// `TransactionDataContext`.
open class TransactionDataRendererSwiftUi: TransactionDataRenderer {
    /// Drawn in the consent prompt; should show only what the user needs to decide.
    public let summary: (_ context: TransactionDataContext) -> AnyView

    /// Drawn on a separate page inside the consent prompt when the user taps the
    /// "View details" button rendered by the prompt, or `nil` for no details page.
    public let details: ((_ context: TransactionDataContext) -> AnyView)?

    public init(
        summary: @escaping (_ context: TransactionDataContext) -> AnyView,
        details: ((_ context: TransactionDataContext) -> AnyView)? = nil
    ) {
        self.summary = summary
        self.details = details
        super.init()
    }
}

/// One block of transaction data in the consent prompt: all items of one type, drawn by its renderer.
enum TransactionDataBlock {
    /// All items of a transaction type the application has a ``TransactionDataRendererSwiftUi`` for, drawn together.
    case wallet(identifier: String, items: [TransactionData<AnyObject>], renderer: TransactionDataRendererSwiftUi)
}

/// Splits the transaction data of a credential into the blocks the consent prompt draws.
///
/// Every item of a transaction type with a ``TransactionDataRendererSwiftUi`` in the repository is
/// drawn together, in the place of the first of them. A type with no usable renderer never reaches
/// here: the consent prompt refuses the request before it is shown, see
/// `checkMissingTransactionDataRenderer()`. Renderers made for another UI toolkit are ignored.
func transactionDataBlocks(
    _ transactionData: [TransactionData<AnyObject>],
    repository: TransactionDataRendererRepository?
) -> [TransactionDataBlock] {
    var seenIdentifiers = Set<String>()
    var blocks: [TransactionDataBlock] = []
    for item in transactionData {
        let identifier = item.type.identifier
        let isFirstOfType = seenIdentifiers.insert(identifier).inserted
        // The consent prompt refuses transaction data without a usable renderer before it is shown:
        // reaching here without one is a bug in the prompt, so fail loudly instead of drawing nothing.
        guard let renderer = repository?.getRenderer(identifier: identifier) as? TransactionDataRendererSwiftUi else {
            fatalError("No usable renderer for transaction type '\(identifier)', which the prompt should have refused")
        }
        if isFirstOfType {
            blocks.append(.wallet(
                identifier: identifier,
                items: transactionData.filter { $0.type.identifier == identifier },
                renderer: renderer
            ))
        }
    }
    return blocks
}

extension TransactionDataRendererRepository {
    /// Adds this toolkit's renderers for the SDK's own transaction types — currently
    /// ``PaymentTransactionRendererSwiftUi`` for `PaymentTransaction`,
    /// ``DelegateTransactionRendererSwiftUi`` for `DelegateTransaction`,
    /// ``PingTransactionRendererSwiftUi`` for `PingTransaction` and
    /// ``TextAcceptanceTransactionRendererSwiftUi`` for `TextAcceptanceTransaction`.
    ///
    /// Called once, where the wallet creates its presentment source. A transaction type with no
    /// renderer in the repository is refused, so a wallet upgrading the SDK should call this to
    /// keep approving the SDK's own types; types the wallet defines itself still need the
    /// wallet's own renderers.
    public func addDefaultSwiftUiRenderers() {
        addRenderer(
            identifier: DelegateTransaction.shared.identifier,
            renderer: DelegateTransactionRendererSwiftUi()
        )
        addRenderer(
            identifier: PaymentTransaction.shared.identifier,
            renderer: PaymentTransactionRendererSwiftUi()
        )
        addRenderer(
            identifier: PingTransaction.shared.identifier,
            renderer: PingTransactionRendererSwiftUi()
        )
        addRenderer(
            identifier: TextAcceptanceTransaction.shared.identifier,
            renderer: TextAcceptanceTransactionRendererSwiftUi()
        )
    }
}


/// Shared acceptance gate for transaction details, with transaction-specific localized wording.
struct TransactionAcceptanceControl: View {
    let context: TransactionDataContext
    let accepted: Bool
    let label: String
    let scrollHint: String
    var spacing: CGFloat = 12
    let onAcceptedChanged: (Bool) -> Void
    @State private var reachedBottomFor: [TransactionData<AnyObject>]?

    var body: some View {
        let canAccept = reachedBottomFor == context.transactionData || context.isScrolledToBottom || accepted
        VStack(alignment: .leading, spacing: spacing) {
            Divider()
            Toggle(isOn: Binding(get: { accepted }, set: onAcceptedChanged)) {
                Text(label)
                    .font(.subheadline)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .disabled(!canAccept)
            Text(scrollHint)
                .font(.caption)
                .foregroundStyle(.secondary)
                .textSelection(.disabled)
                .opacity(canAccept ? 0 : 1)
                .accessibilityHidden(canAccept)
        }
        .onAppear {
            if context.isScrolledToBottom { reachedBottomFor = context.transactionData }
        }
        .onChange(of: context.transactionData) {
            reachedBottomFor = context.isScrolledToBottom ? context.transactionData : nil
        }
        .onChange(of: context.isScrolledToBottom) {
            if context.isScrolledToBottom { reachedBottomFor = context.transactionData }
        }
    }
}
