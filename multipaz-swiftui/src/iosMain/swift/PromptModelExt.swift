
public enum PromptModelError: Error {
    case unexpectedType(expected: String, actual: Any.Type)
}

extension PromptModel {
    public func requestPassphrase(
        reason: Reason,
        passphraseConstraints: PassphraseConstraints,
        passphraseEvaluatorFn: @escaping @Sendable (
            _ enteredPassphrase: String
        ) async -> PassphraseEvaluation?
    ) async throws -> String {
        return try await self.requestPassphrase(
            reason: reason,
            passphraseConstraints: passphraseConstraints,
            passphraseEvaluator: PassphraseEvalulatorHandler(f: passphraseEvaluatorFn)
        )
    }

    @MainActor
    public func convertToHumanReadable(
        reason: Reason,
        passphraseConstraints: PassphraseConstraints?
    ) async throws -> ReasonHumanReadable {
        let result = try await self.toHumanReadable.invoke(
            p1: reason,
            p2: passphraseConstraints
        )
        guard let humanReadable = result as? ReasonHumanReadable else {
            throw PromptModelError.unexpectedType(
                expected: "ReasonHumanReadable",
                actual: type(of: result)
            )
        }
        return humanReadable
    }

    public func showFaceMatcherPrompt(
        matcher: any FaceMatcher,
        referencePortrait: ByteString,
        requireConfirmation: Bool = false
    ) async throws -> KotlinBoolean {
        return try await self.showFaceMatcherPrompt(
            matcher: matcher,
            referencePortrait: referencePortrait,
            reason: FaceMatchingReason.shared,
            requireConfirmation: requireConfirmation
        )
    }

    public func showFaceMatcherLivenessPrompt(
        matcher: any FaceMatcher,
        poses: [FacePose] = [FacePose.front],
        requireConfirmation: Bool = false
    ) async throws -> [FacePose: ByteString]? {
        return try await self.showFaceMatcherLivenessPrompt(
            matcher: matcher,
            poses: poses,
            reason: FaceLivenessReason.shared,
            requireConfirmation: requireConfirmation
        )
    }
}

public extension ConsentOptions {
    static var `default`: ConsentOptions {
        ConsentOptions(showRequestInDetails: false, platformSpecific: nil)
    }

    convenience init(showRequestInDetails: Bool = false) {
        self.init(showRequestInDetails: showRequestInDetails, platformSpecific: nil)
    }
}

public func promptModelRequestConsent(
    requester: Requester,
    trustedRequesterIdentity: TrustedRequesterIdentity?,
    presentmentData: PresentmentData,
    preselectedDocuments: [MultipazDocument],
    onDocumentsInFocus: @escaping ([MultipazDocument]) -> Void,
    transactionDataRendererRepository: TransactionDataRendererRepository? = nil,
    requesterHistory: (any RequesterHistory)? = nil,
    consentOptions: ConsentOptions = .default
) async throws -> PresentmentSelection? {
    return try await promptModelRequestConsent(
        requester: requester,
        trustedRequesterIdentity: trustedRequesterIdentity,
        presentmentData: presentmentData,
        preselectedDocuments: preselectedDocuments,
        onDocumentsInFocus: onDocumentsInFocus,
        transactionDataRendererRepository: transactionDataRendererRepository,
        requesterHistory: requesterHistory,
        classifyPurposesFn: { requester, trustedIdentity, presentmentData, selections in
            defaultClassifyPurposes(
                requester: requester,
                trustedRequesterIdentity: trustedIdentity,
                presentmentData: presentmentData,
                selections: selections
            )
        },
        classifyRiskFn: { requester, trustedIdentity, presentmentData, selections, purposes in
            defaultClassifyRisk(
                requester: requester,
                trustedRequesterIdentity: trustedIdentity,
                presentmentData: presentmentData,
                selections: selections,
                purposes: purposes
            )
        },
        classifySimpleConsentFn: { requester, trustedIdentity, presentmentData, selections in
            defaultClassifySimpleConsent(
                requester: requester,
                trustedRequesterIdentity: trustedIdentity,
                presentmentData: presentmentData,
                selections: selections
            )
        },
        consentOptions: consentOptions
    )
}

private class PassphraseEvalulatorHandler: KotlinSuspendFunction1 {
    let f: @Sendable (
        _ enteredPassphrase: String
    ) async -> PassphraseEvaluation?
    
    init(f: @escaping @Sendable (_ enteredPassphrase: String) async -> PassphraseEvaluation?) {
        self.f = f
    }

    func __invoke(p1: Any?, completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void) {
        let enteredPassphrase = p1 as! String
        let f = self.f
        Task {
            let value = await f(enteredPassphrase)
            completionHandler(value, nil)
        }
    }
}
