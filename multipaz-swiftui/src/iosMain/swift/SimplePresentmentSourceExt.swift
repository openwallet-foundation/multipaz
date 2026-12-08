import Foundation
import ObjectiveC

private var handlersHolderKey: UInt8 = 0

private final class HandlersHolder: NSObject {
    let resolveTrustHandler: AnyObject
    let showConsentPromptHandler: AnyObject?
    let getBadgesHandler: AnyObject
    let getFaceMatchingModeHandler: AnyObject
    
    init(
        resolveTrustHandler: AnyObject,
        showConsentPromptHandler: AnyObject?,
        getBadgesHandler: AnyObject,
        getFaceMatchingModeHandler: AnyObject
    ) {
        self.resolveTrustHandler = resolveTrustHandler
        self.showConsentPromptHandler = showConsentPromptHandler
        self.getBadgesHandler = getBadgesHandler
        self.getFaceMatchingModeHandler = getFaceMatchingModeHandler
    }
}

extension SimplePresentmentSource.Companion {

    /// Creates a new ``SimplePresentmentSource``.
    ///
    ///- Parameters:
    ///   - documetStore: the [DocumentStore] which holds credentials that can be presented.
    ///   - documentTypeRepository: a [DocumentTypeRepository] which holds metadata for document types.
    ///   - zkSystemRepository: the [ZkSystemRepository] to use or `nil`.
    ///   - faceMatcherRepository: the [FaceMatcherRepository] to use or `nil`.
    ///   - eventLogger: an [EventLogger] for logging events or `nil`.
    ///   - requesterHistory: a [RequesterHistory] for tracking relying party interactions or `nil`.
    ///   - resolveTrustFn: a function which can be used to determine if a requester is trusted.
    ///   - transactionDataRendererRepository: the ``TransactionDataRendererRepository`` holding a renderer
    ///     for every transaction type this wallet can show. A request holding a type with no renderer here
    ///     is refused before any prompt is shown, also when `showConsentPromptFn` is given: a custom
    ///     function is only reached for types the wallet declared.
    ///   - showConsentPromptFn: a [ShowConsentPromptFn] used to show a consent prompt when required, or `nil` for
    ///     `promptModelRequestConsent` with `transactionDataRendererRepository`.
    ///   - getBadgesFn: a function to get badges for a document.
    ///   - getFaceMatchingModeFn: a function to determine face matching mode for a credential.
    ///   - preferSignatureToKeyAgreement: whether to use mdoc ECDSA authentication even if mdoc MAC authentication is possible (ISO mdoc only).
    ///   - domainsMdocSignature: the domains to use for ``KeyBoundMdocCredential`` instances using mdoc ECDSA authentication.
    ///   - domainsMdocKeyAgreement: the domains to use for ``KeyBoundMdocCredential`` instances using mdoc MAC authentication.
    ///   - domainsKeylessMdoc: the domains to use for ``KeylessMdocCredential`` instances.
    ///   - domainsKeylessSdJwt: the domains to use for ``KeylessSdJwtVcCredential`` instances.
    ///   - domainsKeyBoundSdJwt: the domains to use for ``KeyBoundSdJwtVcCredential`` instances.
    public func create(
        documentStore: DocumentStore,
        documentTypeRepository: DocumentTypeRepository,
        zkSystemRepository: ZkSystemRepository? = nil,
        eventLogger: EventLogger? = nil,
        requesterHistory: RequesterHistory? = nil,
        getFaceMatcherFn: @escaping () -> FaceMatcher? = { nil },
        resolveTrustFn: @escaping @MainActor @Sendable (
            _ requester: Requester
        ) async -> TrustedRequesterIdentity?,
        transactionDataRendererRepository: TransactionDataRendererRepository? = nil,
        showConsentPromptFn: (@MainActor @Sendable (
            _ requester: Requester,
            _ trustMetadata: TrustedRequesterIdentity?,
            _ presentmentData: PresentmentData,
            _ preselectedDocuments: [MultipazDocument],
            _ onDocumentsInFocus: @escaping @MainActor @Sendable (_ documents: [MultipazDocument]) -> Void
        ) async -> PresentmentSelection?)? = nil,
        getBadgesFn: @escaping @MainActor @Sendable (
            _ document: MultipazDocument
        ) async -> [DocumentBadge] = { document in [] },
        getFaceMatchingModeFn: @escaping @MainActor @Sendable (
            _ credential: Credential,
            _ requesterIdentities: [RequesterIdentity]
        ) async -> FaceMatchingMode = { credential, requesterIdentities in .onlyIfRequested },
        preferSignatureToKeyAgreement: Bool = true,
        domainsMdocSignature: [ String ] = [],
        domainsMdocKeyAgreement: [ String ] = [],
        domainsKeylessMdoc: [ String ] = [],
        domainsKeylessSdJwt: [ String ] = [],
        domainsKeyBoundSdJwt: [ String ] = [],
    ) -> SimplePresentmentSource {
        let resolveTrustHandler = ResolveTrustHandler(f: resolveTrustFn)
        let showConsentPromptHandler = showConsentPromptFn.map { ShowConsentPromptHandler(f: $0) }
        let getBadgesHandler = GetBadgesHandler(f: getBadgesFn)
        let getFaceMatchingModeHandler = GetFaceMatchingModeHandler(f: getFaceMatchingModeFn)
        
        let source = SimplePresentmentSource(
            documentStore: documentStore,
            documentTypeRepository: documentTypeRepository,
            zkSystemRepository: zkSystemRepository,
            eventLogger: eventLogger,
            requesterHistory: requesterHistory,
            getFaceMatcherFn: getFaceMatcherFn,
            resolveTrustFn: resolveTrustHandler,
            transactionDataRendererRepository: transactionDataRendererRepository,
            showConsentPromptFn: showConsentPromptHandler,
            getBadgesFn: getBadgesHandler,
            getFaceMatchingModeFn: getFaceMatchingModeHandler,
            preferSignatureToKeyAgreement: preferSignatureToKeyAgreement,
            domainsMdocSignature: domainsMdocSignature,
            domainsMdocKeyAgreement: domainsMdocKeyAgreement,
            domainsKeylessMdoc: domainsKeylessMdoc,
            domainsKeylessSdJwt: domainsKeylessSdJwt,
            domainsKeyBoundSdJwt: domainsKeyBoundSdJwt
        )
        
        let holder = HandlersHolder(
            resolveTrustHandler: resolveTrustHandler,
            showConsentPromptHandler: showConsentPromptHandler,
            getBadgesHandler: getBadgesHandler,
            getFaceMatchingModeHandler: getFaceMatchingModeHandler
        )
        objc_setAssociatedObject(
            source,
            &handlersHolderKey,
            holder,
            .OBJC_ASSOCIATION_RETAIN_NONATOMIC
        )
        
        return source
    }

}

extension PresentmentSource {
    internal func withShowConsentPrompt(
        _ showConsentPromptFn: @escaping @MainActor @Sendable (
            _ requester: Requester,
            _ trustMetadata: TrustedRequesterIdentity?,
            _ presentmentData: PresentmentData,
            _ preselectedDocuments: [MultipazDocument],
            _ onDocumentsInFocus: @escaping @MainActor @Sendable (_ documents: [MultipazDocument]) -> Void
        ) async -> PresentmentSelection?
    ) -> PresentmentSource {
        let showConsentPromptHandler = ShowConsentPromptHandler(f: showConsentPromptFn)
        let wrapped = self.withShowConsentPrompt(showConsentPromptFn: showConsentPromptHandler)
        objc_setAssociatedObject(
            wrapped,
            &handlersHolderKey,
            showConsentPromptHandler,
            .OBJC_ASSOCIATION_RETAIN_NONATOMIC
        )
        return wrapped
    }
}

private typealias ObjcBlockWithNSArray = @convention(block) (NSArray) -> Void
private typealias ObjcBlockWithDocs = @convention(block) ([MultipazDocument]) -> Void
private typealias ObjcBlockWithAny = @convention(block) (AnyObject) -> Void
private typealias ObjcBlockWithAnyOptional = @convention(block) (Any?) -> Void
private typealias SwiftBlockWithDocs = ([MultipazDocument]) -> Void
private typealias SwiftBlockWithAny = (Any?) -> Void

private func invokeOnDocumentsInFocus(callback: Any?, documents: [MultipazDocument]) {
    guard let callback = callback else { return }
    
    // 1. Try Obj-C blocks
    if let block = callback as? ObjcBlockWithNSArray {
        block(documents as NSArray)
        return
    }
    if let block = callback as? ObjcBlockWithDocs {
        block(documents)
        return
    }
    if let block = callback as? ObjcBlockWithAny {
        block(documents as NSArray)
        return
    }
    if let block = callback as? ObjcBlockWithAnyOptional {
        block(documents)
        return
    }
    
    // 2. Try Swift closures
    if let block = callback as? SwiftBlockWithDocs {
        block(documents)
        return
    }
    if let block = callback as? SwiftBlockWithAny {
        block(documents)
        return
    }
    
    // 3. Try unsafeBitCast for Objective-C block
    if let obj = callback as? AnyObject, NSStringFromClass(type(of: obj)).contains("Block") {
        let block = unsafeBitCast(obj, to: ObjcBlockWithNSArray.self)
        block(documents as NSArray)
        return
    }
    
    // 4. Try selectors
    if let obj = callback as? AnyObject {
        let selector = Selector(("invoke:"))
        if obj.responds(to: selector) {
            _ = obj.perform(selector, with: documents)
            return
        }
        let sel2 = Selector(("invokeWithDocuments:"))
        if obj.responds(to: sel2) {
            _ = obj.perform(sel2, with: documents)
            return
        }
    }
}

private func runResolveTrust(
    requester: Requester,
    f: @escaping @MainActor @Sendable (Requester) async -> TrustedRequesterIdentity?,
    completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void
) {
    Task { @MainActor in
        let value = await f(requester)
        completionHandler(value, nil)
    }
}

private func runShowConsentPrompt(
    requester: Requester,
    trustedRequesterIdentity: TrustedRequesterIdentity?,
    presentmentData: PresentmentData,
    preselectedDocuments: [MultipazDocument],
    onDocumentsInFocusCallback: Any?,
    f: @escaping @MainActor @Sendable (
        _ requester: Requester,
        _ trustedRequesterIdentity: TrustedRequesterIdentity?,
        _ presentmentData: PresentmentData,
        _ preselectedDocuments: [MultipazDocument],
        _ onDocumentsInFocus: @escaping @MainActor @Sendable (_ documents: [MultipazDocument]) -> Void
    ) async -> PresentmentSelection?,
    completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void
) {
    Task { @MainActor in
        let value = await f(
            requester,
            trustedRequesterIdentity,
            presentmentData,
            preselectedDocuments,
            { documents in
                invokeOnDocumentsInFocus(callback: onDocumentsInFocusCallback, documents: documents)
            }
        )
        completionHandler(value, nil)
    }
}

private func runGetBadges(
    document: MultipazDocument,
    f: @escaping @MainActor @Sendable (MultipazDocument) async -> [DocumentBadge],
    completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void
) {
    Task { @MainActor in
        let value = await f(document)
        completionHandler(value, nil)
    }
}

private class ResolveTrustHandler: KotlinSuspendFunction1 {
    let f: @MainActor @Sendable (
        _ requester: Requester
    ) async -> TrustedRequesterIdentity?
    
    init(f: @escaping @MainActor @Sendable (_ requester: Requester) async -> TrustedRequesterIdentity?) {
        self.f = f
    }

    func __invoke(p1: Any?, completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void) {
        let requester = p1 as! Requester
        runResolveTrust(requester: requester, f: self.f, completionHandler: completionHandler)
    }
}

private class ShowConsentPromptHandler: KotlinSuspendFunction5 {
    let f: @MainActor @Sendable (
        _ requester: Requester,
        _ trustedRequesterIdentity: TrustedRequesterIdentity?,
        _ presentmentData: PresentmentData,
        _ preselectedDocuments: [MultipazDocument],
        _ onDocumentsInFocus: @escaping @MainActor @Sendable (_ documents: [MultipazDocument]) -> Void
    ) async -> PresentmentSelection?
    
    init(f: @escaping @MainActor @Sendable (
        _ requester: Requester,
        _ trustedRequesterIdentity: TrustedRequesterIdentity?,
        _ presentmentData: PresentmentData,
        _ preselectedDocuments: [MultipazDocument],
        _ onDocumentsInFocus: @escaping @MainActor @Sendable (_ documents: [MultipazDocument]) -> Void
    ) async -> PresentmentSelection?) {
        self.f = f
    }

    func __invoke(p1: Any?, p2: Any?, p3: Any?, p4: Any?, p5: Any?, completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void) {
        let requester = p1 as! Requester
        let trustedRequesterIdentity = p2 as! TrustedRequesterIdentity?
        let presentmentData = p3 as! PresentmentData
        let preselectedDocuments = p4 as! [MultipazDocument]
        let onDocumentsInFocusCallback = p5
        runShowConsentPrompt(
            requester: requester,
            trustedRequesterIdentity: trustedRequesterIdentity,
            presentmentData: presentmentData,
            preselectedDocuments: preselectedDocuments,
            onDocumentsInFocusCallback: onDocumentsInFocusCallback,
            f: self.f,
            completionHandler: completionHandler
        )
    }
}

private class GetBadgesHandler: KotlinSuspendFunction1 {
    let f: @MainActor @Sendable (
        _ document: MultipazDocument
    ) async -> [DocumentBadge]
    
    init(f: @escaping @MainActor @Sendable (_ document: MultipazDocument) async -> [DocumentBadge]) {
        self.f = f
    }

    func __invoke(p1: Any?, completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void) {
        let document = p1 as! MultipazDocument
        runGetBadges(document: document, f: self.f, completionHandler: completionHandler)
    }
}

private func runGetFaceMatchingMode(
    credential: Credential,
    requesterIdentities: [RequesterIdentity],
    f: @escaping @MainActor @Sendable (Credential, [RequesterIdentity]) async -> FaceMatchingMode,
    completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void
) {
    Task { @MainActor in
        let value = await f(credential, requesterIdentities)
        completionHandler(value, nil)
    }
}

private class GetFaceMatchingModeHandler: KotlinSuspendFunction2 {
    let f: @MainActor @Sendable (
        _ credential: Credential,
        _ requesterIdentities: [RequesterIdentity]
    ) async -> FaceMatchingMode
    
    init(f: @escaping @MainActor @Sendable (
        _ credential: Credential,
        _ requesterIdentities: [RequesterIdentity]
    ) async -> FaceMatchingMode) {
        self.f = f
    }

    func __invoke(p1: Any?, p2: Any?, completionHandler: @escaping @Sendable (Any?, (any Error)?) -> Void) {
        let credential = p1 as! Credential
        let requesterIdentities = p2 as! [RequesterIdentity]
        runGetFaceMatchingMode(
            credential: credential,
            requesterIdentities: requesterIdentities,
            f: self.f,
            completionHandler: completionHandler
        )
    }
}

