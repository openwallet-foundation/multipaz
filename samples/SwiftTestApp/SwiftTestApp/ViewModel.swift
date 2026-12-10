import Foundation
import UIKit
import Multipaz
import Observation
import SwiftUI

@MainActor
@Observable
class ViewModel {

    var path: [Destination] = []
    var useTransactionDataRenderers: Bool = false
    var showRequestInDetails: Bool = false
    private let swiftTestAppTransactionDataRenderers = makeSwiftTestAppTransactionDataRenderers()

    /// The SDK's renderers for the SDK's own transaction types, used when the app's own are off.
    private static func makeDefaultTransactionDataRenderers() -> TransactionDataRendererRepository {
        let renderers = TransactionDataRendererRepository()
        renderers.addDefaultSwiftUiRenderers()
        return renderers
    }
    private let defaultTransactionDataRenderers = ViewModel.makeDefaultTransactionDataRenderers()

    /// The renderers the consent prompt uses for transaction data: the app's own when the setting
    /// is on, the SDK's for its own types otherwise. A type with no renderer in either is refused.
    var transactionDataRendererRepository: TransactionDataRendererRepository {
        useTransactionDataRenderers ? swiftTestAppTransactionDataRenderers : defaultTransactionDataRenderers
    }
    var pendingToastMessage: String? = nil

    let verticalCardListState = VerticalCardListState()

    /// Pushes a destination onto the navigation stack without iOS's default horizontal slide animation.
    /// Used for in-place transitions (such as focusing a card in `VerticalCardListScreen`).
    func push(_ destination: Destination) {
        if path.last != destination {
            var transaction = Transaction()
            transaction.disablesAnimations = true
            withTransaction(transaction) {
                path.append(destination)
            }
        }
    }

    /// Pops the top destination off the navigation stack without iOS's default horizontal slide-to-right animation.
    /// Used after in-place animations (such as card unfocus) have already completed visually.
    func popWithoutAnimation() {
        if !path.isEmpty {
            var transaction = Transaction()
            transaction.disablesAnimations = true
            withTransaction(transaction) {
                path.removeLast()
            }
        }
    }

    var isLoading: Bool = true

    var storage: Storage!
    var secureArea: SecureArea!
    var softwareSecureArea: SecureArea!
    var secureAreaRepository: SecureAreaRepository!
    var documentTypeRepository: DocumentTypeRepository!
    var documentStore: DocumentStore!
    var documentModel: DocumentModel!
    var readerTrustManager: TrustManager!
    var issuerTrustManager: TrustManager!
    var requesterHistory: RequesterHistory!
    var provisioningModel: ProvisioningModel!
    var provisioningSupport: ProvisioningSupport!
    var faceMatcherRepository: FaceMatcherRepository!
    var selectedFaceMatcher: String = "facenet"
    var bleUseL2CAP: Bool = false
    var bleExportPeripheralAddress: Bool = true
    var bleUsePeripheralAddress: Bool = true
    var isReaderQrTransacting: Bool = false
    var readerQrStatusMessage: String? = nil

    private var pendingReaderQrUri: String? = nil
    private var readerQrTask: Task<Void, Never>? = nil
    private var readerQrStatusClearTask: Task<Void, Never>? = nil

    let promptModel = Platform.shared.promptModel
    
    private let presentmentModel = PresentmentModel()

    func load() async {
        PromptModel.Companion.shared.setGlobal(promptModel: promptModel)
        
        faceMatcherRepository = FaceMatcherRepository()
        faceMatcherRepository.add(faceMatcher: FaceNetFaceMatcher(modelBytes: FaceTestData.shared.testModel))
        faceMatcherRepository.add(faceMatcher: FaceNetFaceMatcher(modelBytes: FaceTestData.shared.testModel, debug: true))
        faceMatcherRepository.add(faceMatcher: CustomUiFaceMatcher(getStorage: { [weak self] in self?.storage }))
        
        storage = IosStorage(
            storageFileUrl: FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: Bundle.main.object(forInfoDictionaryKey: "AppGroupID") as! String)!
                .appendingPathComponent("storage.db"),
            excludeFromBackup: true
        )
        secureArea = try! await Platform.shared.getSecureArea(storage: storage)
        softwareSecureArea = try! await SoftwareSecureArea.companion.create(storage: storage)
        secureAreaRepository = SecureAreaRepository.Builder()
            .add(secureArea: secureArea)
            .add(secureArea: softwareSecureArea)
            .build()
        documentTypeRepository = DocumentTypeRepository()
        documentTypeRepository.addKnownTypes(locale: LocalizedStrings.shared.getCurrentLocale())
        documentTypeRepository.addUtopiaTypes(locale: LocalizedStrings.shared.getCurrentLocale())
        documentStore = DocumentStore.Builder(
            storage: storage,
            secureAreaRepository: secureAreaRepository
        ).build()
        requesterHistory = SimpleRequesterHistory(
            storage: storage,
            partitionId: "default",
            clock: KotlinClockCompanion.shared.getSystem()
        )
        readerTrustManager = TrustManager(storage: storage, identifier: "default", partitionId: "default_default")
        try! await readerTrustManager.deleteAll()
        try! await readerTrustManager.addX509Cert(
            certificate: X509Cert.companion.fromPem(
                pemEncoding: """
                -----BEGIN CERTIFICATE-----
                MIICYTCCAeegAwIBAgIQOSV5JyesOLKHeDc+0qmtuTAKBggqhkjOPQQDAzAzMQswCQYDVQQGDAJV
                UzEkMCIGA1UEAwwbTXVsdGlwYXogSWRlbnRpdHkgUmVhZGVyIENBMB4XDTI1MDcwNTEyMjAyMVoX
                DTMwMDcwNTEyMjAyMVowMzELMAkGA1UEBgwCVVMxJDAiBgNVBAMMG011bHRpcGF6IElkZW50aXR5
                IFJlYWRlciBDQTB2MBAGByqGSM49AgEGBSuBBAAiA2IABD4UX5jabDLuRojEp9rsZkAEbP8Icuj3
                qN4wBUYq6UiOkoULMOLUb+78Ygonm+sJRwqyDJ9mxYTjlqliW8PpDfulQZejZo2QGqpB9JPInkrC
                Bol5T+0TUs0ghkE5ZQBsVKOBvzCBvDAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIB
                ADBWBgNVHR8ETzBNMEugSaBHhkVodHRwczovL2dpdGh1Yi5jb20vb3BlbndhbGxldC1mb3VuZGF0
                aW9uLWxhYnMvaWRlbnRpdHktY3JlZGVudGlhbC9jcmwwHQYDVR0OBBYEFM+kr4eQcxKWLk16F2Rq
                zBxFcZshMB8GA1UdIwQYMBaAFM+kr4eQcxKWLk16F2RqzBxFcZshMAoGCCqGSM49BAMDA2gAMGUC
                MQCQ+4+BS8yH20KVfSK1TSC/RfRM4M9XNBZ+0n9ePg9ftXUFt5e4lBddK9mL8WznJuoCMFuk8ey4
                lKnb4nubv5iPIzwuC7C0utqj7Fs+qdmcWNrSYSiks2OEnjJiap1cPOPk2g==
                -----END CERTIFICATE-----
                """.trimmingCharacters(in: .whitespacesAndNewlines)
            ),
            metadata: TrustMetadata(
                displayName: "Multipaz Identity Reader",
                displayIcon: UIImage(named: "multipaz-logo")!.pngData()!.toByteString(),
                displayIconUrl: nil,
                privacyPolicyUrl: nil,
                disclaimer: nil,
                testOnly: true,
                extensions: [:]
            )
        )
        try! await readerTrustManager.addX509Cert(
            certificate: X509Cert.companion.fromPem(
                pemEncoding: """
                -----BEGIN CERTIFICATE-----
                MIICiTCCAg+gAwIBAgIQQd/7PXEzsmI+U14J2cO1bjAKBggqhkjOPQQDAzBHMQswCQYDVQQGDAJV
                UzE4MDYGA1UEAwwvTXVsdGlwYXogSWRlbnRpdHkgUmVhZGVyIENBIChVbnRydXN0ZWQgRGV2aWNl
                cykwHhcNMjUwNzE5MjMwODE0WhcNMzAwNzE5MjMwODE0WjBHMQswCQYDVQQGDAJVUzE4MDYGA1UE
                AwwvTXVsdGlwYXogSWRlbnRpdHkgUmVhZGVyIENBIChVbnRydXN0ZWQgRGV2aWNlcykwdjAQBgcq
                hkjOPQIBBgUrgQQAIgNiAATqihOe05W3nIdyVf7yE4mHJiz7tsofcmiNTonwYsPKBbJwRTHa7AME
                +ToAfNhPMaEZ83lBUTBggsTUNShVp1L5xzPS+jK0tGJkR2ny9+UygPGtUZxEOulGK5I8ZId+35Gj
                gb8wgbwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwVgYDVR0fBE8wTTBLoEmg
                R4ZFaHR0cHM6Ly9naXRodWIuY29tL29wZW53YWxsZXQtZm91bmRhdGlvbi1sYWJzL2lkZW50aXR5
                LWNyZWRlbnRpYWwvY3JsMB0GA1UdDgQWBBSbz9r9IFmXjiGGnH3Siq90geurxTAfBgNVHSMEGDAW
                gBSbz9r9IFmXjiGGnH3Siq90geurxTAKBggqhkjOPQQDAwNoADBlAjEAomqjfJe2k162S5Way3sE
                BTcj7+DPvaLJcsloEsj/HaThIsKWqQlQKxgNu1rE/XryAjB/Gq6UErgWKlspp+KpzuAAWaKk+bMj
                cM4aKOKOU3itmB+9jXTQ290Dc8MnWVwQBs4=
                -----END CERTIFICATE-----
                """.trimmingCharacters(in: .whitespacesAndNewlines)
            ),
            metadata: TrustMetadata(
                displayName: "Multipaz Identity Reader (Untrusted Devices)",
                displayIcon: UIImage(named: "multipaz-logo")!.pngData()!.toByteString(),
                displayIconUrl: nil,
                privacyPolicyUrl: nil,
                disclaimer: nil,
                testOnly: true,
                extensions: [:]
            )
        )
        try! await readerTrustManager.addX509Cert(
                certificate: X509Cert.companion.fromPem(
                    pemEncoding: """
                        -----BEGIN CERTIFICATE-----
                        MIICfjCCAgSgAwIBAgIQJcmMK89tPNDdH7WpEBuqQDAKBggqhkjOPQQDAzBAMTEwLwYDVQQDDChW
                        ZXJpZmllciBSb290IGF0IGh0dHBzOi8vd3MuZGF2aWR6MjUubmV0MQswCQYDVQQGDAJVUzAeFw0y
                        NjAxMjgxMzExMDhaFw00MTAxMjQxMzExMDhaMEAxMTAvBgNVBAMMKFZlcmlmaWVyIFJvb3QgYXQg
                        aHR0cHM6Ly93cy5kYXZpZHoyNS5uZXQxCzAJBgNVBAYMAlVTMHYwEAYHKoZIzj0CAQYFK4EEACID
                        YgAEuSk/1XRVNYel5yV3RgxtUNlUE85dLTjyKItqz1RUNyOZ7ZHzH4oadb6WnCcLbl5Px+f6i8yt
                        cyh4diTQWG2gtuSRxo05PfeZR2rBy0ToZvoVgI9j8nDbfyRGEMrSTHf4o4HCMIG/MA4GA1UdDwEB
                        /wQEAwIBBjASBgNVHRMBAf8ECDAGAQH/AgEBMCIGA1UdEgQbMBmGF2h0dHBzOi8vd3MuZGF2aWR6
                        MjUubmV0MDUGA1UdHwQuMCwwKqAooCaGJGh0dHBzOi8vd3MuZGF2aWR6MjUubmV0L2NybC92ZXJp
                        ZmllcjAdBgNVHQ4EFgQU1TlDuv6QRGOCxyVsiV4KfUT0yvMwHwYDVR0jBBgwFoAU1TlDuv6QRGOC
                        xyVsiV4KfUT0yvMwCgYIKoZIzj0EAwMDaAAwZQIwUSENplERttXfOr7yHxbdIhcHdlVEaXLUDbPy
                        XcXW1hbL168wE0ykh6v0grJcD/P1AjEA23KTndS1cXfSi5jLDyB+OZY6O5EpVhxjxwZDwucfo2L1
                        zPTt/emPh8XuL625gPbY
                        -----END CERTIFICATE-----
                        """.trimmingCharacters(in: .whitespacesAndNewlines)
                ),
                metadata: TrustMetadata(
                    displayName: "David's Identity Verifier",
                    displayIcon: UIImage(named: "multipaz-logo")!.pngData()!.toByteString(),
                    displayIconUrl: nil,
                    privacyPolicyUrl: "https://apps.multipaz.org",
                    disclaimer: nil,
                    testOnly: true,
                    extensions: [:]
                )
            )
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
                    displayIcon: UIImage(named: "multipaz-logo")!.pngData()!.toByteString(),
                    displayIconUrl: nil,
                    privacyPolicyUrl: "https://apps.multipaz.org",
                    disclaimer: nil,
                    testOnly: true,
                    extensions: [:]
                )
            )
        try! await SwiftTestAppBundledCerts.shared.addToolsVerifierReaderRoots(
            trustManager: readerTrustManager,
            displayIcon: UIImage(named: "multipaz-logo")!.pngData()!.toByteString()
        )
        issuerTrustManager = TrustManager(
            storage: storage,
            identifier: "issuers",
            partitionId: "default_issuers"
        )
        try! await issuerTrustManager.deleteAll()
        try! await SwiftTestAppBundledCerts.shared.addTestAppIacas(
            trustManager: issuerTrustManager,
            displayIcon: UIImage(named: "multipaz-logo")!.pngData()!.toByteString()
        )
        
        self.provisioningModel = ProvisioningModel(
            documentProvisioningHandler: DocumentProvisioningHandler.companion.create(
                secureArea: secureArea,
                documentStore: documentStore,
                metadataHandler: nil,
                defaultDocumentProvisioningSettings: DocumentProvisioningSettings(
                    minValidTime: 5*86400*1000_000_000,
                    keyBoundCredentialMaxUses: 1,
                    keyBoundCredentialNumPerDomain: 5,
                    keylessCredentialMaxUses: Int32.max,
                    keylessCredentialNumPerDomain: 1,
                    userAuthTimeout: 0,
                    requestUserAuth: true,
                    requestNoUserAuth: true,
                    mdocUserAuthDomain: "mdoc_user_auth",
                    mdocNoUserAuthDomain: "mdoc_no_user_auth",
                    sdJwtUserAuthDomain: "sdjwt_user_auth",
                    sdJwtNoUserAuthDomain: "sdjwt_no_user_auth",
                    sdJwtKeylessDomain: "sdjwt_keyless",
                    mdocKeylessDomain: "mdoc_keyless"
                ),
                selectSecureAreaFn: { appData, suggestedCreateKeySettings in
                    print("in selectSecureAreaFn: appData=\(String(describing: appData)), algorithm=\(suggestedCreateKeySettings.algorithm)")
                    return SelectedSecureArea(
                        secureArea: self.secureArea,
                        createKeySettings: suggestedCreateKeySettings
                    )
                }
            ),
            httpClient: HttpClient(engineFactory: Darwin()) { config in
                config.followRedirects = false
            },
            promptModel: promptModel,
            authorizationSecureArea: secureArea,
            eventLogger: nil
        )
        self.provisioningSupport = ProvisioningSupport(
            storage: storage,
            secureArea: secureArea
        )
        await self.provisioningSupport.initialize()
        
        let dcApi = try! await DigitalCredentialsIos.companion.create()
        if dcApi.registerAvailable {
            // Keep in sync with samples/SwiftTestApp/SwiftTestApp/SwiftTestApp.entitlements
            try! await documentStore.setIosMdocDoctypes(value: [
                "eu.europa.ec.av.1",
                "eu.europa.ec.eudi.pid.1",
                "org.iso.18013.5.1.mDL",
                "org.iso.23220.photoid.1",
            ])
            try! await documentStore.setIosSdJwtVcTypes(value: [
                "urn:eudi:pid:1",
            ])
            do {
                try await dcApi.register(
                    documentStore: documentStore,
                    documentTypeRepository: documentTypeRepository,
                    selectedProtocols: dcApi.supportedProtocols,
                    forceRegistration: false
                )
            } catch {
                print("Error registering with DigitalCredentials API: \(error)")
            }
            Task {
                for await event in documentStore.eventFlow {
                    if event is DocumentCredentialUsageUpdated {
                        continue
                    }
                    do {
                        try await dcApi.register(
                            documentStore: documentStore,
                            documentTypeRepository: documentTypeRepository,
                            selectedProtocols: dcApi.supportedProtocols,
                            forceRegistration: false
                        )
                    } catch {
                        print("Error updating DC registration: \(error)")
                    }
                }
            }
        }
        
        documentModel = try! await DocumentModel(
            documentStore: documentStore,
            documentTypeRepository: documentTypeRepository,
            badgeFunction: { document in await self.getBadges(document: document) }
        )
    
        isLoading = false
        if let pendingUri = pendingReaderQrUri {
            pendingReaderQrUri = nil
            startReaderQrPresentment(uri: pendingUri)
        }
    }

    func handleReaderQrUri(_ uri: String) {
        let prefix = ReaderEngagement.companion.QR_URI_PREFIX
        guard uri.hasPrefix(prefix),
              !uri.hasPrefix("\(prefix)//"),
              uri.count > prefix.count else {
            Logger.shared.w(tag: "ViewModel", msg: "Ignoring invalid Reader QR URI: \(uri)")
            return
        }
        if isLoading {
            pendingReaderQrUri = uri
            return
        }
        startReaderQrPresentment(uri: uri)
    }

    func cancelReaderQrPresentment() {
        readerQrTask?.cancel()
        readerQrTask = nil
        readerQrStatusClearTask?.cancel()
        readerQrStatusClearTask = nil
        isReaderQrTransacting = false
        readerQrStatusMessage = nil
    }

    private func startReaderQrPresentment(uri: String) {
        guard readerQrTask == nil else {
            Logger.shared.w(tag: "ViewModel", msg: "Reader QR presentment already in progress")
            return
        }
        readerQrStatusClearTask?.cancel()
        readerQrStatusClearTask = nil
        isReaderQrTransacting = true
        readerQrStatusMessage = "Connecting to reader..."
        let transportOptions = MdocTransportOptions(
            bleUseL2CAP: bleUseL2CAP,
            bleExportPeripheralAddress: bleExportPeripheralAddress,
            bleUsePeripheralAddress: bleUsePeripheralAddress
        )
        readerQrTask = Task {
            do {
                try await Iso18013ReaderQrPresentment(
                    uri: uri,
                    source: getSource(),
                    transportFactory: MdocTransportFactoryDefault(),
                    options: transportOptions,
                    preferredConnectionMethodOrder: [
                        "ble:direct_l2cap_central:",
                        "ble:gatt_central:",
                        "ble:gatt_peripheral:"
                    ],
                    bleDirectL2capEnabled: true,
                    supportedCurves: [.p256, .p384, .p521],
                    capabilities: [
                        Capability.readerAuthAllSupport: Simple.companion.TRUE,
                        Capability.extendedRequestSupport: Simple.companion.TRUE
                    ],
                    preselectedDocuments: [],
                    connectionTimeout: KotlinDurationCompanion.shared.fromSeconds(seconds: 15),
                    timeout: KotlinDurationCompanion.shared.fromSeconds(seconds: 15),
                    timeoutSubsequentRequests: KotlinDurationCompanion.shared.fromSeconds(seconds: 30),
                    onConnecting: {},
                    onWaitingForRequest: { [weak self] in
                        Task { @MainActor [weak self] in
                            if self?.isReaderQrTransacting == true {
                                self?.readerQrStatusMessage = "Waiting for request..."
                            }
                        }
                    },
                    onWaitingForUserInput: {},
                    onDocumentsInFocus: { _ in },
                    onSendingResponse: {},
                    onDeviceRequest: { _ in },
                    onTelemetry: { _ in }
                )
                self.isReaderQrTransacting = false
                self.readerQrStatusMessage = "The data was shared"
            } catch {
                self.isReaderQrTransacting = false
                if Task.isCancelled {
                    self.readerQrStatusMessage = nil
                } else {
                    Logger.shared.e(tag: "ViewModel", msg: "Reader QR presentment failed: \(error)")
                    self.readerQrStatusMessage = "Reader QR failed: \(error.localizedDescription)"
                }
            }
            self.readerQrTask = nil
            if self.readerQrStatusMessage != nil {
                self.readerQrStatusClearTask = Task {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    if !Task.isCancelled {
                        self.readerQrStatusMessage = nil
                    }
                }
            }
        }
    }
    
    // For testing of the badge rendering, always add a badge with the document name
    func getBadges(document: MultipazDocument) async -> [DocumentBadge] {
        let displayName = document.displayName ?? "Unknown Document"
        let hash = displayName.hashValue
        let red = (hash >> 16) & 0xFF
        let green = (hash >> 8) & 0xFF
        let blue = hash & 0xFF
        let badge = DocumentBadge(
            text: displayName,
            color: DocumentBadgeColor(red: Int32(red), green: Int32(green), blue: Int32(blue))
        )
        return [ badge ]
    }
    
    func addSelfsignedMdoc(
        documentType: DocumentType,
        displayName: String,
        typeDisplayName: String,
        cardArtResourceName: String,
    ) async {
        let now = Date.now
        let signedAt = now
        let validFrom = now
        let validUntil = Calendar.current.date(byAdding: .year, value: 1, to: validFrom)!
        let document = try! await documentStore.createDocument(
            displayName: displayName,
            typeDisplayName: typeDisplayName,
            cardArt: UIImage(named: cardArtResourceName)!.pngData()!.toByteString(),
            issuerLogo: nil,
            authorizationData: nil,
            appData: nil,
            created: now.toKotlinInstant(),
            readerIdentifiers: [],
            metadata: nil,
            openID4VCIClaimDescriptions: []
        )
        var deviceKeyAuthorizedDataElements: [String: [String]] = [:]
        if documentType.mdocDocumentType?.supportsPortraitImageEquivalence != nil {
            deviceKeyAuthorizedDataElements[ISO_23220_5_CHV_1_NAMESPACE] = [
                ISO_23220_5_CHV_1_DATA_ELEMENT
            ]
        }
        try! await SwiftTestAppBundledCerts.shared.addSelfSignedMdocCredentials(
            document: document,
            documentType: documentType,
            secureArea: secureArea,
            signedAt: signedAt.toKotlinInstant().truncateToWholeSeconds(),
            validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
            validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
            deviceKeyAuthorizedDataElements: deviceKeyAuthorizedDataElements
        )
        try! await document.edit(editActionFn: { editor in
            editor.provisioned = true
        })
    }
    
    func getSource() -> PresentmentSource {
        return SimplePresentmentSource.companion.create(
            documentStore: documentStore,
            documentTypeRepository: documentTypeRepository,
            zkSystemRepository: nil,
            requesterHistory: requesterHistory,
            getFaceMatcherFn: {
                if self.selectedFaceMatcher == "None" {
                    return nil
                }
                return self.faceMatcherRepository.lookup(name: self.selectedFaceMatcher)
                    ?? self.faceMatcherRepository.all.first { $0.displayName == self.selectedFaceMatcher }
                    ?? self.faceMatcherRepository.defaultMatcher
            },
            resolveTrustFn: { requester in
                for requesterIdentity in requester.requesterIdentities {
                    let certChain = requesterIdentity.certChain
                    let result = try! await self.readerTrustManager.verify(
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
            transactionDataRendererRepository: self.transactionDataRendererRepository,
            showConsentPromptFn: { requester, trustedRequesterIdentity, presentmentData, preselectedDocuments, onDocumentsInFocus in
                // The source above already refused transaction data its renderers cannot show, so
                // a missing-renderer refusal never reaches this catch: prompt errors end the
                // request as a dismissal, the way a cancelled prompt does.
                do {
                    return try await promptModelRequestConsent(
                        requester: requester,
                        trustedRequesterIdentity: trustedRequesterIdentity,
                        presentmentData: presentmentData,
                        preselectedDocuments: preselectedDocuments,
                        onDocumentsInFocus: { documents in onDocumentsInFocus(documents) },
                        transactionDataRendererRepository: self.transactionDataRendererRepository,
                        requesterHistory: self.requesterHistory,
                        consentOptions: ConsentOptions(showRequestInDetails: self.showRequestInDetails)
                    )
                } catch {
                    Logger.shared.e(tag: "ViewModel", msg: "Consent refused: \(error)")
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
}

    
