//
//  DocumentProviderExtension.swift
//  DocumentProviderExtension
//
//  Created by David Zeuthen on 10/8/25.
//  Copyright © 2025 orgName. All rights reserved.
//

import ExtensionKit
import IdentityDocumentServices
import IdentityDocumentServicesUI
@preconcurrency import Multipaz
import SwiftUI

fileprivate let TAG = "DocumentProviderExtension"

private class ExtensionLogPrinter: NSObject, LoggerLogPrinter {
    private let maxChunkLength = 800

    func print(level: LoggerLogPrinterLevel, tag: String, msg: String, throwable: KotlinThrowable?) {
        let levelStr: String
        switch level {
        case .debug: levelStr = "DEBUG"
        case .info: levelStr = "INFO"
        case .warning: levelStr = "WARNING"
        case .error: levelStr = "ERROR"
        default: levelStr = level.name
        }

        var fullMsg = msg
        if let throwable = throwable {
            fullMsg += "\nEXCEPTION: \(throwable)"
        }

        let lines = fullMsg.components(separatedBy: "\n")
        for line in lines {
            if line.count <= maxChunkLength {
                NSLog("Multipaz: [%@] [%@] %@", levelStr, tag, line)
            } else {
                var remaining = line[...]
                while !remaining.isEmpty {
                    let chunk = remaining.prefix(maxChunkLength)
                    NSLog("Multipaz: [%@] [%@] %@", levelStr, tag, String(chunk))
                    remaining = remaining.dropFirst(maxChunkLength)
                }
            }
        }
    }
}

private var isLoggingSetup = false

private func initializeLogging() {
    guard !isLoggingSetup else { return }
    isLoggingSetup = true
    Logger.shared.logPrinter = ExtensionLogPrinter()
    Logger.shared.d(tag: TAG, msg: "Initialized logging")
}

/// The renderers the consent prompt uses for transaction data: the SDK's own for the SDK's own
/// types. A type with no renderer here is refused, so a transaction type the extension does not
/// know is never approved blind.
func getTransactionDataRenderers() -> TransactionDataRendererRepository {
    let renderers = TransactionDataRendererRepository()
    renderers.addDefaultSwiftUiRenderers()
    return renderers
}

func getPresentmentSource() async -> PresentmentSource {
    let storage = TestAppConfiguration.shared.storage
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
    
    let ephemeralStorage = EphemeralStorage(clock: KotlinClockCompanion().getSystem())
    let readerTrustManager = TrustManager(storage: ephemeralStorage, identifier: "default", partitionId: "default_default")
    try! await readerTrustManager.addX509Cert(
        certificate: X509Cert.companion.fromPem(
            pemEncoding: """
                -----BEGIN CERTIFICATE-----
                MIICaTCCAe+gAwIBAgIQtzUvFDCKLUBWQAZ4UnCw5zAKBggqhkjOPQQDAzA3MQswCQYDVQQGDAJV
                UzEoMCYGA1UEAwwfdmVyaWZpZXIubXVsdGlwYXoub3JnIFJlYWRlciBDQTAeFw0yNTA2MTkyMjE2
                MzJaFw0zMDA2MTkyMjE2MzJaMDcxCzAJBgNVBAYMAlVTMSgwJgYDVQQDDB92ZXJpZmllci5tdWx0
                aXBhei5vcmcgUmVhZGVyIENBMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEa6oCzC8rfHfwVOmQf83W
                yHEQFE8HrLK+NxsufJDrSFgMXjhRvPt3fIjlMyRAaf94Y25Ux9tXg+28EzzB/xG7q8P/FQ9nOSJk
                w4cQJVdD/ufN599uVdfp1URdG95Vncuoo4G/MIG8MA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8E
                CDAGAQH/AgEAMFYGA1UdHwRPME0wS6BJoEeGRWh0dHBzOi8vZ2l0aHViLmNvbS9vcGVud2FsbGV0
                LWZvdW5kYXRpb24tbGFicy9pZGVudGl0eS1jcmVkZW50aWFsL2NybDAdBgNVHQ4EFgQUsYQ5hS9K
                buq/6mKtvFHQgfdIhykwHwYDVR0jBBgwFoAUsYQ5hS9Kbuq/6mKtvFHQgfdIhykwCgYIKoZIzj0E
                AwMDaAAwZQIwKh87sK/cMbzuc9PFvyiSRedr2RoP0fuFK0X8ddOpi6hEMOapHL/Gs/QByROCpDpk
                AjEA2yLSJDZEu1GI8uChAsDBZwJPtv5KHUjq1Vpok69SNn+zzb1mNpqmiey+tchPBjZm
                -----END CERTIFICATE-----
                """.trimmingCharacters(in: .whitespacesAndNewlines)
        ),
        metadata: TrustMetadata(
            displayName: "Multipaz Verifier",
            displayIcon: nil,
            displayIconUrl: "https://www.multipaz.org/multipaz-logo-200x200.png",
            privacyPolicyUrl: "https://apps.multipaz.org",
            disclaimer: nil,
            testOnly: true,
            extensions: [:]
        )
    )
    for (displayName, cert) in [
        ("Multipaz Tools Verifier", TestAppBundledReaderRoots.shared.toolsVerifierEcCert),
        ("Multipaz Tools Verifier (PQ)", TestAppBundledReaderRoots.shared.toolsVerifierPqCert),
        ("Multipaz Tools Verifier (PQ/T)", TestAppBundledReaderRoots.shared.toolsVerifierPqtCert),
    ] {
        try! await readerTrustManager.addX509Cert(
            certificate: cert,
            metadata: TrustMetadata(
                displayName: displayName,
                displayIcon: nil,
                displayIconUrl: "https://www.multipaz.org/multipaz-logo-200x200.png",
                privacyPolicyUrl: "https://tools.multipaz.org",
                disclaimer: nil,
                testOnly: true,
                extensions: [:]
            )
        )
    }
    try! await readerTrustManager.addX509Cert(
        certificate: X509Cert.companion.fromPem(
            pemEncoding: """
                -----BEGIN CERTIFICATE-----
                MIICPzCCAcWgAwIBAgIQBpWf6aJhn7GaGv3AffPk8TAKBggqhkjOPQQDAzAiMSAwHgYDVQQDDBdN
                dWx0aXBheiBURVNUIFJlYWRlciBDQTAeFw0yNTA3MjYyMDEwMzBaFw0zMDA3MjYyMDEwMzBaMCIx
                IDAeBgNVBAMMF011bHRpcGF6IFRFU1QgUmVhZGVyIENBMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE
                L/cxWy6+d5Yf5LX/qkPQhyIhUGoPBIdlJxcaJ/l8gJOOvNSTQlBUvuzD8paQkZKs6fHvt3aGLiGL
                /bLYMhiQHmO7kVpz9DCI6+X82aZfiaSLMiHCrBC9yF1QiqahaKZxo4G/MIG8MA4GA1UdDwEB/wQE
                AwIBBjASBgNVHRMBAf8ECDAGAQH/AgEAMFYGA1UdHwRPME0wS6BJoEeGRWh0dHBzOi8vZ2l0aHVi
                LmNvbS9vcGVud2FsbGV0LWZvdW5kYXRpb24tbGFicy9pZGVudGl0eS1jcmVkZW50aWFsL2NybDAd
                BgNVHQ4EFgQU0B8Z/qjh8qzVXpR5JDdtmPmVx+kwHwYDVR0jBBgwFoAU0B8Z/qjh8qzVXpR5JDdt
                mPmVx+kwCgYIKoZIzj0EAwMDaAAwZQIxALxFZApDi8GcLiF6DXM41Krw+gtjxg4xzQfScuwgBtXf
                KPyHJ0RVMukttE+BEKNzjwIwHW7yJad8/+oSQf6hDo/JtMcdCvUk/gvzczJX7dDUpOGIxEmLmnCg
                H2bY+I2qhZCt
                -----END CERTIFICATE-----
                """.trimmingCharacters(in: .whitespacesAndNewlines)
        ),
        metadata: TrustMetadata(
            displayName: "David's Identity Verifier",
            displayIcon: nil,
            displayIconUrl: "https://www.multipaz.org/multipaz-logo-200x200.png",
            privacyPolicyUrl: "https://apps.multipaz.org",
            disclaimer: nil,
            testOnly: true,
            extensions: [:]
        )
    )
    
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
                if result.isTrusted, let trustPoint = result.trustPoints.first {
                    Logger.shared.d(tag: TAG, msg: "resolveTrust: Matched '\(trustPoint.metadata.displayName)'")
                    return TrustedRequesterIdentity(
                        identity: requesterIdentity,
                        trustMetadata: trustPoint.metadata
                    )
                }
            }
            if !requester.requesterIdentities.isEmpty {
                Logger.shared.d(tag: TAG, msg: "resolveTrust: No matching trust point for \(requester.requesterIdentities.count) identities")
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
            TestAppUtils.shared.CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
            TestAppUtils.shared.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT,
            TestAppUtils.shared.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ,
        ],
        domainsMdocKeyAgreement: [TestAppUtils.shared.CREDENTIAL_DOMAIN_MDOC_MAC_USER_AUTH],
        domainsKeylessMdoc: [TestAppUtils.shared.CREDENTIAL_DOMAIN_MDOC_KEYLESS],
        domainsKeylessSdJwt: [TestAppUtils.shared.CREDENTIAL_DOMAIN_SDJWT_KEYLESS],
        domainsKeyBoundSdJwt: [TestAppUtils.shared.CREDENTIAL_DOMAIN_SDJWT_USER_AUTH]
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
                        initializeLogging()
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
                        initializeLogging()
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
                        initializeLogging()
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
                    initializeLogging()
                    return await getPresentmentSource()
                },
                transactionDataRendererRepository: getTransactionDataRenderers()
            )
        }
#endif
    }

    func performRegistrationUpdates() async {
        initializeLogging()
        Logger.shared.d(tag: TAG, msg: "in performRegistrationUpdates")
        let source = await getPresentmentSource()
        do {
            let dcApi = try await DigitalCredentialsIos.companion.create()
            try await dcApi.register(
                documentStore: source.documentStore,
                documentTypeRepository: source.documentTypeRepository,
                selectedProtocols: dcApi.supportedProtocols,
                forceRegistration: false
            )
            Logger.shared.d(tag: TAG, msg: "Successfully registered credentials")
        } catch {
            Logger.shared.e(tag: TAG, msg: "Error registering credentials: \(error)")
        }
        
    }
}

// Hack to work around the "shared source" problem. This will break if we
// ever call any Swift functions to load resources in the MultipazSwift
// framework but that's unlikely since this is mostly Kotlin anyway.
//
extension Foundation.Bundle {
    static var module: Bundle = main
}
