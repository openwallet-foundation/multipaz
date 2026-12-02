import Foundation

/// Optional clock override used by deterministic unit/snapshot tests.
nonisolated(unsafe) public var swiftUiClockForTesting: (() -> Date)? = nil

/// Optional time zone override used by deterministic unit/snapshot tests.
nonisolated(unsafe) public var swiftUiTimeZoneForTesting: Foundation.TimeZone? = nil

extension URL {
    /// Gets the serialized origin according to the [WHATWG HTML standard](https://html.spec.whatwg.org/multipage/browsers.html#origin).
    ///
    /// - Returns: The serialized origin.
    public func getOrigin() -> String {
        guard let scheme, let host else {
            return ""
        }
        var origin = "\(scheme)://\(host)"
        if let port, (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
            origin += ":\(port)"
        }
        return origin
    }
}

extension Duration {
    /// Gets the duration as a number of milliseconds since the Epoch.
    ///
    /// - Returns: The duration as number of milliseconds since the Epoch.
    public func toMilliseconds() -> Int64 {
        return components.seconds*1_000 + components.attoseconds/1_000_000_000_000_000
    }
}

extension TrustMetadata {
    public convenience init(
        displayName: String?,
        displayIcon: ByteString?,
        displayIconUrl: String?,
        privacyPolicyUrl: String?,
        disclaimer: String?,
        testOnly: Bool,
        extensions: [String: String]
    ) {
        self.init(
            displayName: displayName,
            displayIcon: displayIcon,
            displayIconUrl: displayIconUrl,
            privacyPolicyUrl: privacyPolicyUrl,
            disclaimer: disclaimer,
            testOnly: testOnly,
            extensions: extensions,
            identifier: nil
        )
    }
}

// Needed until it's possible to annotate in Kotlin.
//
extension Requester: @unchecked Sendable {}
extension TrustMetadata: @unchecked Sendable {}
extension TrustedRequesterIdentity: @unchecked Sendable {}
extension RequesterHistoryEntry: @unchecked Sendable {}
extension MultipazDocument: @unchecked Sendable {}
extension PresentmentSource: @unchecked Sendable {}
extension DocumentTypeRepository: @unchecked Sendable {}
extension PresentmentSelection: @unchecked Sendable {}
extension Tags: @unchecked Sendable {}
extension Tags.Editor: @unchecked Sendable {}
extension PassphraseEvaluation: @unchecked Sendable {}
extension MultipazDocument.Editor: @unchecked Sendable {}
extension DocumentProvisioningSettings: @unchecked Sendable {}
extension CredentialMetadata: @unchecked Sendable {}
extension ProvisioningMetadata: @unchecked Sendable {}
extension DocumentBadge: @unchecked Sendable {}
extension PresentmentData: @unchecked Sendable {}
extension CreateKeySettings: @unchecked Sendable {}
extension SelectedSecureArea: @unchecked Sendable {}
extension ByteString: @unchecked Sendable {}

