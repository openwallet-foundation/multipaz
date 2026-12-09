//
//  DocumentProviderExtension.swift
//  IdentityDocumentProviderExtension
//
//  Created by David Zeuthen on 1/28/26.
//

import ExtensionKit
import IdentityDocumentServices
import IdentityDocumentServicesUI
import SwiftUI
@preconcurrency import Multipaz
import Multipaz

/// The renderers the consent prompt uses for transaction data: the SDK's own for the SDK's own
/// types. A type with no renderer here is refused, so a transaction type the extension does not
/// know is never approved blind.
func getTransactionDataRenderers() -> TransactionDataRendererRepository {
    let renderers = TransactionDataRendererRepository()
    renderers.addDefaultSwiftUiRenderers()
    return renderers
}

func getPresentmentSource() async -> PresentmentSource {
    let storage = IosStorage(
        storageFileUrl: FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Bundle.main.object(forInfoDictionaryKey: "AppGroupID") as! String)!
            .appendingPathComponent("storage.db"),
        excludeFromBackup: true
    )
    let secureArea = try! await Platform.shared.getSecureArea(storage: storage)
    let softwareSecureArea = try! await SoftwareSecureArea.companion.create(storage: storage)
    let secureAreaRepository = SecureAreaRepository.Builder()
        .add(secureArea: secureArea)
        .add(secureArea: softwareSecureArea)
        .build()
    let documentTypeRepository = DocumentTypeRepository()
    documentTypeRepository.addKnownTypes(locale: LocalizedStrings.shared.getCurrentLocale())
    documentTypeRepository.addUtopiaTypes(locale: LocalizedStrings.shared.getCurrentLocale())
    let documentStore = DocumentStore.Builder(
        storage: storage,
        secureAreaRepository: secureAreaRepository
    ).build()
    
    let readerTrustManager = TrustManager(storage: storage, identifier: "default", partitionId: "default_default")
    
    let zkSystemRepository = ZkSystemRepository()
    // Note: the RAM limit for IdentityDocumentProvider is 120 MB as of iOS 26 and
    //   Longfellow v0.9 uses around ~200MB. So until Apple increases the RAM limit
    //   for this extension ZKP will likely not work.
    //
    let longfellow = LongfellowZkSystem()
    longfellow.addDefaultCircuits()
    zkSystemRepository.add(zkSystem: longfellow)
    return SimplePresentmentSource.companion.create(
        documentStore: documentStore,
        documentTypeRepository: documentTypeRepository,
        zkSystemRepository: zkSystemRepository,
        resolveTrustFn: { requester in
            for requesterIdentity in requester.requesterIdentities {
                let certChain = requesterIdentity.certChain
                let result = try! await readerTrustManager.verify(
                    chain: certChain.certificates,
                    atTime: KotlinClockCompanion().getSystem().now(),
                    validateCaValidity: true
                )
                if result.isTrusted && result.trustPoints.first != nil {
                    return TrustedRequesterIdentity(
                        identity: requesterIdentity,
                        trustMetadata: result.trustPoints.first!.metadata
                    )
                }
            }
            return nil
        },
        showConsentPromptFn: { requester, trustedRequesterIdentity, presentmentData, preselectedDocuments, onDocumentsInFocus in
            // Silent consent: nothing is drawn, so any transaction data was already refused — this
            // source holds no renderers, and promptModelSilentConsent() never approves what it
            // cannot show. This catch sees the other errors only.
            do {
                return try await promptModelSilentConsent(
                    requester: requester,
                    trustedRequesterIdentity: trustedRequesterIdentity,
                    presentmentData: presentmentData,
                    preselectedDocuments: preselectedDocuments,
                    onDocumentsInFocus: { documents in onDocumentsInFocus(documents) }
                )
            } catch {
                Logger.shared.e(tag: "DocumentProviderExtension", msg: "Consent refused: \(error)")
                return nil
            }
        },
        preferSignatureToKeyAgreement: false,
        domainsMdocSignature: [
            "mdoc_user_auth",
            "mdoc_user_auth_pqt",
            "mdoc_user_auth_pq",
            "mdoc_no_user_auth",
            "mdoc_no_user_auth_pqt",
            "mdoc_no_user_auth_pq",
        ],
        domainsMdocKeyAgreement: [],
        domainsKeylessMdoc: ["mdoc_keyless"],
        domainsKeylessSdJwt: ["sdjwt_keyless"],
        domainsKeyBoundSdJwt: ["sdjwt_user_auth", "sdjwt_no_user_auth"]
    )
}

@main
struct DocumentProviderExtension: IdentityDocumentProvider {

    var body: some IdentityDocumentRequestScene {
#if compiler(>=6.4)
        // Prefer the raw request if we're on iOS 27.3 or later since
        // this will allow us to handle generic transaction data. It
        // does mean that iOS will always show a wallet selector
        // *even* if we're the only wallet who can handle a request.
        //
        if #available(iOS 27.3, *) {
            ISO18013MobileDocumentRawRequestScene { context in
                RequestAuthorizationView(
                    requestContext: context,
                    getPresentmentSource: {
                        return await getPresentmentSource()
                    },
                    transactionDataRendererRepository: getTransactionDataRenderers()
                )
            }
        }
        if #available(iOS 27.3, *) {
            OpenID4VPRawRequestScene { context in
                RequestAuthorizationView(
                    requestContext: context,
                    getPresentmentSource: {
                        return await getPresentmentSource()
                    },
                    transactionDataRendererRepository: getTransactionDataRenderers()
                )
            }
        }
        if #unavailable(iOS 27.3) {
            ISO18013MobileDocumentRequestScene { context in
                RequestAuthorizationView(
                    requestContext: context,
                    getPresentmentSource: {
                        return await getPresentmentSource()
                    },
                    transactionDataRendererRepository: getTransactionDataRenderers()
                )
            }
        }
#else
        ISO18013MobileDocumentRequestScene { context in
            RequestAuthorizationView(
                requestContext: context,
                getPresentmentSource: {
                    return await getPresentmentSource()
                },
                transactionDataRendererRepository: getTransactionDataRenderers()
            )
        }
#endif
    }

    func performRegistrationUpdates() async {
        print("In performRegistrationUpdates()")
        let source = await getPresentmentSource()
        let dcApi = try! await DigitalCredentialsIos.companion.create()
        if dcApi.registerAvailable {
            do {
                try await dcApi.register(
                    documentStore: source.documentStore,
                    documentTypeRepository: source.documentTypeRepository,
                    selectedProtocols: dcApi.supportedProtocols,
                    forceRegistration: true
                )
            } catch {
                print("Error registering with DigitalCredentials API: \(error)")
            }
        }
    }
}
