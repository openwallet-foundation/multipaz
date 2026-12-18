import SwiftUI
import Multipaz

private enum RequestType: String, CaseIterable {
    case mdlUsTransportation = "mDL: US transportation"
    case mdlAgeOver21AndPortrait = "mDL: Age over 21 + portrait"
    case mdlMandatory = "mDL: Mandatory data elements"
    case mdlAll = "mDL: All data elements"
    case mdlNameAndAddressPartiallyStored = "mDL: Name and address (partially stored)"
    case mdlNameAndAddressAllStored = "mDL: Name and address (all stored)"
    case photoIdMandatory = "PhotoID: Mandatory data elements (two docs)"
    case payment = "DPC: Payment Confirmation"
    case paymentOnlyConf = "DPC: Payment Confirmation (only confirmation)"
    case ap2Delegate = "AP2: let an agent spend up to 400 USD"
    case openid4vpComplexExampleFromAppendixD = "Complex example from OpenID4VP Appendix D"
    case mdlAndBoardingPass = "mDL AND Boarding pass"
    case mdlAndOptionalBoardingPass = "mDL AND optional Boarding pass"
    case mdlAndOptionalBoardingPassSepUseCases = "mDL AND optional Boarding pass (separate use cases)"
    case mdlOrBoardingPass = "mDL OR Boarding pass"
    case borderCrossing = "Border crossing"
    case borderCrossingNoRetain = "Border crossing (no retain)"
}

private enum TrustPointType: String, CaseIterable {
    case utopiaMarketplace = "Utopia Marketplace"
    case utopiaMarketplaceNoPrivacyPolicy = "Utopia Marketplace (no privacy policy)"
    case multipazIdentityReader = "Multipaz Identity Reader"
    case utopiaAirlines = "Utopia Airlines"
    case none = "None"
}

private enum EncryptionTarget: String, CaseIterable {
    case utopiaCbp = "Utopia Customs and Border Protection"
    case none = "None"
}

private enum VerifierOrigin: String, CaseIterable {
    case none = "None"
    case verifierMultipazOrg = "https://verifier.multipaz.org"
    case otherExampleCom = "https://other.example.com"
}

struct ConsentPromptScreen: View {
    @Environment(ViewModel.self) private var viewModel
    @State private var selectedRequestTypeString = RequestType.allCases.first!.rawValue
    @State private var selectedTrustPointTypeString = TrustPointType.allCases.first!.rawValue
    @State private var selectedEncryptionTargetString = EncryptionTarget.allCases.first!.rawValue
    @State private var selectedVerifierOriginString = VerifierOrigin.allCases.first!.rawValue

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Request")
                    .font(.headline)
                ComboBox(
                    options: RequestType.allCases.map { $0.rawValue },
                    selection: $selectedRequestTypeString,
                    placeholder: "Pick one..."
                )
                
                Text("Trust Point")
                    .font(.headline)
                ComboBox(
                    options: TrustPointType.allCases.map { $0.rawValue },
                    selection: $selectedTrustPointTypeString,
                    placeholder: "Pick one..."
                )

                Text("Encryption Target")
                    .font(.headline)
                ComboBox(
                    options: EncryptionTarget.allCases.map { $0.rawValue },
                    selection: $selectedEncryptionTargetString,
                    placeholder: "Pick one..."
                )

                Text("Verifier Origin")
                    .font(.headline)
                ComboBox(
                    options: VerifierOrigin.allCases.map { $0.rawValue },
                    selection: $selectedVerifierOriginString,
                    placeholder: "Pick one..."
                )

                Toggle(
                    "Use app-provided transaction data renderers",
                    isOn: Binding(
                        get: { viewModel.useTransactionDataRenderers },
                        set: { viewModel.useTransactionDataRenderers = $0 }
                    )
                )

                Toggle(
                    "Show request in details",
                    isOn: Binding(
                        get: { viewModel.showRequestInDetails },
                        set: { viewModel.showRequestInDetails = $0 }
                    )
                )

                VStack {
                    Button(action: {
                        Task {
                            do {
                                let requestData = try await calcRequestData(
                                    requestType: RequestType(rawValue: selectedRequestTypeString)!,
                                    trustPointType: TrustPointType(rawValue: selectedTrustPointTypeString)!,
                                    encryptionTarget: EncryptionTarget(rawValue: selectedEncryptionTargetString)!,
                                    verifierOrigin: VerifierOrigin(rawValue: selectedVerifierOriginString)!
                                )
                                let selection = try await promptModelRequestConsent(
                                    requester: requestData.requester,
                                    trustedRequesterIdentity: requestData.trustedRequesterIdentity,
                                    presentmentData: requestData.presentmentData,
                                    preselectedDocuments: [],
                                    onDocumentsInFocus: { documents in },
                                    transactionDataRendererRepository: viewModel.transactionDataRendererRepository,
                                    requesterHistory: viewModel.requesterHistory,
                                    consentOptions: ConsentOptions(showRequestInDetails: viewModel.showRequestInDetails)
                                )
                                if selection != nil {
                                    try? await viewModel.requesterHistory.recordShare(
                                        requester: requestData.requester,
                                        trustedRequesterIdentity: requestData.trustedRequesterIdentity
                                    )
                                    print("Selection: \(selection!)")
                                } else {
                                    print("Consent prompt was dismissed!")
                                }
                            } catch {
                                // A refusal is not a dismissal: the type's data has no renderer that can show it.
                                print("Consent prompt was refused: \(error)")
                            }
                        }
                    }) {
                        Text("Show consent prompt")
                    }.buttonStyle(.borderedProminent).buttonBorderShape(.capsule)
                }
                .frame(maxWidth: .infinity)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle("Consent Prompt")
        .padding()
    }
}

private struct RequestData {
    let requester: Requester
    let presentmentData: PresentmentData
    let trustedRequesterIdentity: TrustedRequesterIdentity?
}

private enum DemoRequestError: Error {
    case missingAp2CannedRequest
}

private func calcRequestData(
    requestType: RequestType,
    trustPointType: TrustPointType,
    encryptionTarget: EncryptionTarget,
    verifierOrigin: VerifierOrigin
) async throws -> RequestData {
    let storage = EphemeralStorage(clock: KotlinClockCompanion.shared.getSystem())
    let secureArea = try! await Platform.shared.getSecureArea(storage: storage)
    let secureAreaRepository = SecureAreaRepository.Builder()
        .add(secureArea: secureArea)
        .build()
    let documentTypeRepository = DocumentTypeRepository()
    documentTypeRepository.addKnownTypes(locale: LocalizedStrings.shared.getCurrentLocale())
    documentTypeRepository.addUtopiaTypes(locale: LocalizedStrings.shared.getCurrentLocale())
    let documentStore = DocumentStore.Builder(
        storage: storage,
        secureAreaRepository: secureAreaRepository
    ).build()
    
    let mdlCardArt = UIImage(named: "driving_license_card_art")!.pngData()!
    let photoIdCardArt = UIImage(named: "photo_id_card_art")!.pngData()!
    let boardingPassCardArt = UIImage(named: "boarding-pass-utopia-airlines")!.pngData()!
    let paymentCardArt = UIImage(named: "payment_card_art")!.pngData()!
    let utopiaMarketplaceLogo = UIImage(named: "utopia-marketplace")!.pngData()!
    let utopiaAirlinesLogo = UIImage(named: "utopia-airlines")!.pngData()!
    let utopiaCbpLogo = UIImage(named: "utopia-cbp")!.pngData()!
    
    let now = Date.now
    let signedAt = now
    let validFrom = now
    let validUntil = Calendar.current.date(byAdding: .year, value: 1, to: validFrom)!
    let iacaKey = try! await Crypto.shared.createEcPrivateKey(curve: EcCurve.p256)
    let iacaCert = try! await MdocUtil.shared.generateIacaCertificate(
        iacaKey: AsymmetricKey.AnonymousExplicit(privateKey: iacaKey, algorithm: Algorithm.esp256),
        subject: X500Name.companion.fromName(name: "CN=Test IACA Key"),
        serial: ASN1Integer.companion.fromRandom(numBits: 128, random: KotlinRandom.companion),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        issuerAltNameUrl: "https://issuer.example.com",
        crlUrl: "https://issuer.example.com/crl",
        revocationAggregationUri: nil
    )
    let dsKey = try! await Crypto.shared.createEcPrivateKey(curve: EcCurve.p256)
    let dsCert = try! await MdocUtil.shared.generateDsCertificate(
        iacaKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [iacaCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
        dsKey: dsKey.publicKey,
        subject: X500Name.companion.fromName(name: "CN=Test DS Key"),
        serial:  ASN1Integer.companion.fromRandom(numBits: 128, random: KotlinRandom.companion),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        crlUrl: "https://issuer.example.com/crl",
        revocationAggregationUri: nil
    )
    
    let mdlDoc = try! await documentStore.createDocument(
        displayName: "Erika's driving license",
        typeDisplayName: "Utopia driving license",
        cardArt: mdlCardArt.toByteString(),
        issuerLogo: nil,
        authorizationData: nil,
        appData: nil,
        created: now.toKotlinInstant(),
        readerIdentifiers: [],
        metadata: nil,
        openID4VCIClaimDescriptions: []
    )
    let _ = try! await DrivingLicense.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    ).createMdocCredentialWithSampleData(
        document: mdlDoc,
        secureArea: secureArea,
        createKeySettings: CreateKeySettings(
            algorithm: Algorithm.esp256,
            nonce: ByteStringBuilder(initialCapacity: 3).appendString(string: "123").toByteString(),
            userAuthenticationRequired: true,
            userAuthenticationTimeout: 0,
            validFrom: nil,
            validUntil: nil
        ),
        dsKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [dsCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
        signedAt: signedAt.toKotlinInstant().truncateToWholeSeconds(),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        expectedUpdate: nil,
        domain: "mdoc",
        randomProvider: KotlinRandom.companion,
        includeElement: { _, _ in KotlinBoolean(value: true) },
        deviceKeyAuthorizedNamespaces: [],
        deviceKeyAuthorizedDataElements: [:]
    )
    
    let photoIdDoc = try! await documentStore.createDocument(
        displayName: "Erika's Photo ID",
        typeDisplayName: "Utopia Photo ID",
        cardArt: photoIdCardArt.toByteString(),
        issuerLogo: nil,
        authorizationData: nil,
        appData: nil,
        created: now.toKotlinInstant(),
        readerIdentifiers: [],
        metadata: nil,
        openID4VCIClaimDescriptions: []
    )
    let _ = try! await PhotoID.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    ).createMdocCredentialWithSampleData(
        document: photoIdDoc,
        secureArea: secureArea,
        createKeySettings: CreateKeySettings(
            algorithm: Algorithm.esp256,
            nonce: ByteStringBuilder(initialCapacity: 3).appendString(string: "123").toByteString(),
            userAuthenticationRequired: true,
            userAuthenticationTimeout: 0,
            validFrom: nil,
            validUntil: nil
        ),
        dsKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [dsCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
        signedAt: signedAt.toKotlinInstant().truncateToWholeSeconds(),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        expectedUpdate: nil,
        domain: "mdoc",
        randomProvider: KotlinRandom.companion,
        includeElement: { _, _ in KotlinBoolean(value: true) },
        deviceKeyAuthorizedNamespaces: [],
        deviceKeyAuthorizedDataElements: [:]
    )
    
    let photoIdDoc2 = try! await documentStore.createDocument(
        displayName: "Erika's Photo ID #2",
        typeDisplayName: "Utopia Photo ID",
        cardArt: photoIdCardArt.toByteString(),
        issuerLogo: nil,
        authorizationData: nil,
        appData: nil,
        created: now.toKotlinInstant(),
        readerIdentifiers: [],
        metadata: nil,
        openID4VCIClaimDescriptions: []
    )
    let _ = try! await PhotoID.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    ).createMdocCredentialWithSampleData(
        document: photoIdDoc2,
        secureArea: secureArea,
        createKeySettings: CreateKeySettings(
            algorithm: Algorithm.esp256,
            nonce: ByteStringBuilder(initialCapacity: 3).appendString(string: "123").toByteString(),
            userAuthenticationRequired: true,
            userAuthenticationTimeout: 0,
            validFrom: nil,
            validUntil: nil
        ),
        dsKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [dsCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
        signedAt: signedAt.toKotlinInstant().truncateToWholeSeconds(),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        expectedUpdate: nil,
        domain: "mdoc",
        randomProvider: KotlinRandom.companion,
        includeElement: { _, _ in KotlinBoolean(value: true) },
        deviceKeyAuthorizedNamespaces: [],
        deviceKeyAuthorizedDataElements: [:]
    )
    
    let boardingPassDoc = try! await documentStore.createDocument(
        displayName: "Utopia 815 BOS to SFO",
        typeDisplayName: "Utopia Airlines boarding pass",
        cardArt: boardingPassCardArt.toByteString(),
        issuerLogo: nil,
        authorizationData: nil,
        appData: nil,
        created: now.toKotlinInstant(),
        readerIdentifiers: [],
        metadata: nil,
        openID4VCIClaimDescriptions: []
    )
    let _ = try! await UtopiaBoardingPass.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    ).createMdocCredentialWithSampleData(
        document: boardingPassDoc,
        secureArea: secureArea,
        createKeySettings: CreateKeySettings(
            algorithm: Algorithm.esp256,
            nonce: ByteStringBuilder(initialCapacity: 3).appendString(string: "123").toByteString(),
            userAuthenticationRequired: true,
            userAuthenticationTimeout: 0,
            validFrom: nil,
            validUntil: nil
        ),
        dsKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [dsCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
        signedAt: signedAt.toKotlinInstant().truncateToWholeSeconds(),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        expectedUpdate: nil,
        domain: "mdoc",
        randomProvider: KotlinRandom.companion,
        includeElement: { _, _ in KotlinBoolean(value: true) },
        deviceKeyAuthorizedNamespaces: [],
        deviceKeyAuthorizedDataElements: [:]
    )
    
    let paymentDoc = try! await documentStore.createDocument(
        displayName: "Erika's Payment Card Credential",
        typeDisplayName: "Payment Card",
        cardArt: paymentCardArt.toByteString(),
        issuerLogo: nil,
        authorizationData: nil,
        appData: nil,
        created: now.toKotlinInstant(),
        readerIdentifiers: [],
        metadata: nil,
        openID4VCIClaimDescriptions: []
    )
    let _ = try! await DigitalPaymentCredential.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    ).createMdocCredentialWithSampleData(
        document: paymentDoc,
        secureArea: secureArea,
        createKeySettings: CreateKeySettings(
            algorithm: Algorithm.esp256,
            nonce: ByteStringBuilder(initialCapacity: 3).appendString(string: "123").toByteString(),
            userAuthenticationRequired: true,
            userAuthenticationTimeout: 0,
            validFrom: nil,
            validUntil: nil
        ),
        dsKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [dsCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
        signedAt: signedAt.toKotlinInstant().truncateToWholeSeconds(),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        expectedUpdate: nil,
        domain: "mdoc",
        randomProvider: KotlinRandom.companion,
        includeElement: { _, _ in KotlinBoolean(value: true) },
        deviceKeyAuthorizedNamespaces: [
            PaymentTransaction.shared.openId4VpMdocResponseNamespace,
            PingTransaction.shared.openId4VpMdocResponseNamespace,
        ],
        deviceKeyAuthorizedDataElements: [
            ISO_18013_TRANSACTION_DATA_NAMESPACE: [
                PaymentTransaction.shared.identifier,
                PingTransaction.shared.identifier,
            ]
        ]
    )
    
    try! await addCredentialsForOpenID4VPComplexExample(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [dsCert]),
            privateKey: dsKey,
            algorithm: Algorithm.esp256
        ),
    )
    
    let mdlDocType = DrivingLicense.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    )
    let photoIdDocType = PhotoID.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    )
    let paymentDocType = DigitalPaymentCredential.shared.getDocumentType(
        locale: LocalizedStrings.shared.getCurrentLocale()
    )
    
    let zks: [ZkSystemSpec] = []
    let ap2Request: SingleDocumentCannedRequest?
    let ap2DcqlString: String?
    if requestType == .ap2Delegate {
        guard let cannedRequest = documentTypeRepository.extraSingleDocumentCannedRequests.first(where: {
            $0.id == "ap2_delegate"
        }), let jsonRequest = cannedRequest.jsonRequest else {
            throw DemoRequestError.missingAp2CannedRequest
        }
        ap2Request = cannedRequest
        ap2DcqlString = jsonRequest.toDcqlString()
        let _ = try await documentStore.provisionSdJwtVc(
            displayName: "Erika's Payment Card (SD-JWT)",
            vct: DigitalPaymentCredentialSdJwt.shared.CARD_VCT,
            claims: ["credential_id": "UT-DPC-1234", "network": "multipaz", "last_four": "1234"],
            secureArea: secureArea,
            signedAt: signedAt,
            validFrom: validFrom,
            validUntil: validUntil,
            dsKey: AsymmetricKey.X509CertifiedExplicit(
                certChain: X509CertChain(certificates: [dsCert]),
                privateKey: dsKey,
                algorithm: Algorithm.esp256
            )
        )
    } else {
        ap2Request = nil
        ap2DcqlString = nil
    }
    let dcqlString: String? = switch requestType {
    case .ap2Delegate:
        ap2DcqlString
    case .mdlUsTransportation:
        mdlDocType.cannedRequests.first(where: { cr in cr.id == "us-transportation" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .mdlAgeOver21AndPortrait:
        mdlDocType.cannedRequests.first(where: { cr in cr.id == "age_over_21_and_portrait" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .mdlMandatory:
        mdlDocType.cannedRequests.first(where: { cr in cr.id == "mandatory" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .mdlAll:
        mdlDocType.cannedRequests.first(where: { cr in cr.id == "full" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .mdlNameAndAddressPartiallyStored:
        mdlDocType.cannedRequests.first(where: { cr in cr.id == "name-and-address-partially-stored" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .mdlNameAndAddressAllStored:
        mdlDocType.cannedRequests.first(where: { cr in cr.id == "name-and-address-all-stored" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .photoIdMandatory:
        photoIdDocType.cannedRequests.first(where: { cr in cr.id == "mandatory" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .payment:
        paymentDocType.cannedRequests.first(where: { cr in cr.id == "payment_transaction" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .paymentOnlyConf:
        paymentDocType.cannedRequests.first(where: { cr in cr.id == "payment_transaction_only_conf" })!.mdocRequest!.toDcqlString(zkSystemSpecs: zks)
    case .openid4vpComplexExampleFromAppendixD:
        """
            {
              "credentials": [
                {
                  "id": "pid",
                  "format": "dc+sd-jwt",
                  "meta": {
                    "vct_values": ["https://credentials.example.com/identity_credential"]
                  },
                  "claims": [
                    {"path": ["given_name"]},
                    {"path": ["family_name"]},
                    {"path": ["address", "street_address"]}
                  ]
                },
                {
                  "id": "other_pid",
                  "format": "dc+sd-jwt",
                  "meta": {
                    "vct_values": ["https://othercredentials.example/pid"]
                  },
                  "claims": [
                    {"path": ["given_name"]},
                    {"path": ["family_name"]},
                    {"path": ["address", "street_address"]}
                  ]
                },
                {
                  "id": "pid_reduced_cred_1",
                  "format": "dc+sd-jwt",
                  "meta": {
                    "vct_values": ["https://credentials.example.com/reduced_identity_credential"]
                  },
                  "claims": [
                    {"path": ["family_name"]},
                    {"path": ["given_name"]}
                  ]
                },
                {
                  "id": "pid_reduced_cred_2",
                  "format": "dc+sd-jwt",
                  "meta": {
                    "vct_values": ["https://cred.example/residence_credential"]
                  },
                  "claims": [
                    {"path": ["postal_code"]},
                    {"path": ["locality"]},
                    {"path": ["region"]}
                  ]
                },
                {
                  "id": "nice_to_have",
                  "format": "dc+sd-jwt",
                  "meta": {
                    "vct_values": ["https://company.example/company_rewards"]
                  },
                  "claims": [
                    {"path": ["rewards_number"]}
                  ]
                }
              ],
              "credential_sets": [
                {
                  "options": [
                    [ "pid" ],
                    [ "other_pid" ],
                    [ "pid_reduced_cred_1", "pid_reduced_cred_2" ]
                  ]
                },
                {
                  "required": false,
                  "options": [
                    [ "nice_to_have" ]
                  ]
                }
              ]
            }
        
        """
    case .mdlAndBoardingPass:
        """
            {
              "credentials": [
                {
                  "id": "mdl",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.iso.18013.5.1.mDL"
                  },
                  "claims": [
                    { "path": ["org.iso.18013.5.1", "family_name" ] },
                    { "path": ["org.iso.18013.5.1", "given_name" ] },
                    { "path": ["org.iso.18013.5.1", "birth_date" ] },
                    { "path": ["org.iso.18013.5.1", "issue_date" ] },
                    { "path": ["org.iso.18013.5.1", "expiry_date" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_country" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_authority" ] },
                    { "path": ["org.iso.18013.5.1", "document_number" ] },
                    { "path": ["org.iso.18013.5.1", "portrait" ] },
                    { "path": ["org.iso.18013.5.1", "un_distinguishing_sign" ] }
                  ]
                },
                {
                  "id": "boarding-pass",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.multipaz.example.boarding-pass.1"
                  },
                  "claims": [
                    { "path": ["org.multipaz.example.boarding-pass.1", "passenger_name" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "seat_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "flight_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "departure_time" ] }
                  ]
                }
              ],
              "credential_sets": [
                {
                  "options": [
                    [ "mdl", "boarding-pass" ]
                  ]
                }
              ]
            }
        """
    case .mdlAndOptionalBoardingPass:
        """
            {
              "credentials": [
                {
                  "id": "mdl",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.iso.18013.5.1.mDL"
                  },
                  "claims": [
                    { "path": ["org.iso.18013.5.1", "family_name" ] },
                    { "path": ["org.iso.18013.5.1", "given_name" ] },
                    { "path": ["org.iso.18013.5.1", "birth_date" ] },
                    { "path": ["org.iso.18013.5.1", "issue_date" ] },
                    { "path": ["org.iso.18013.5.1", "expiry_date" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_country" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_authority" ] },
                    { "path": ["org.iso.18013.5.1", "document_number" ] },
                    { "path": ["org.iso.18013.5.1", "portrait" ] },
                    { "path": ["org.iso.18013.5.1", "un_distinguishing_sign" ] }
                  ]
                },
                {
                  "id": "boarding-pass",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.multipaz.example.boarding-pass.1"
                  },
                  "claims": [
                    { "path": ["org.multipaz.example.boarding-pass.1", "passenger_name" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "seat_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "flight_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "departure_time" ] }
                  ]
                }
              ],
              "credential_sets": [
                {
                  "options": [
                    [ "mdl", "boarding-pass" ],
                    [ "mdl" ]
                  ]
                }
              ]
            }
        """
    case .mdlAndOptionalBoardingPassSepUseCases:
       """
            {
              "credentials": [
                {
                  "id": "mdl",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.iso.18013.5.1.mDL"
                  },
                  "claims": [
                    { "path": ["org.iso.18013.5.1", "family_name" ] },
                    { "path": ["org.iso.18013.5.1", "given_name" ] },
                    { "path": ["org.iso.18013.5.1", "birth_date" ] },
                    { "path": ["org.iso.18013.5.1", "issue_date" ] },
                    { "path": ["org.iso.18013.5.1", "expiry_date" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_country" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_authority" ] },
                    { "path": ["org.iso.18013.5.1", "document_number" ] },
                    { "path": ["org.iso.18013.5.1", "portrait" ] },
                    { "path": ["org.iso.18013.5.1", "un_distinguishing_sign" ] }
                  ]
                },
                {
                  "id": "boarding-pass",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.multipaz.example.boarding-pass.1"
                  },
                  "claims": [
                    { "path": ["org.multipaz.example.boarding-pass.1", "passenger_name" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "seat_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "flight_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "departure_time" ] }
                  ]
                }
              ],
              "credential_sets": [
                {
                  "options": [
                    [ "mdl" ]
                  ]
                },
                {
                  "required": false,
                  "options": [
                    [ "boarding-pass" ]
                  ]
                }
              ]
            }
       """
    case .mdlOrBoardingPass:
        """
            {
              "credentials": [
                {
                  "id": "mdl",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.iso.18013.5.1.mDL"
                  },
                  "claims": [
                    { "path": ["org.iso.18013.5.1", "family_name" ] },
                    { "path": ["org.iso.18013.5.1", "given_name" ] },
                    { "path": ["org.iso.18013.5.1", "birth_date" ] },
                    { "path": ["org.iso.18013.5.1", "issue_date" ] },
                    { "path": ["org.iso.18013.5.1", "expiry_date" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_country" ] },
                    { "path": ["org.iso.18013.5.1", "issuing_authority" ] },
                    { "path": ["org.iso.18013.5.1", "document_number" ] },
                    { "path": ["org.iso.18013.5.1", "portrait" ] },
                    { "path": ["org.iso.18013.5.1", "un_distinguishing_sign" ] }
                  ]
                },
                {
                  "id": "boarding-pass",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "org.multipaz.example.boarding-pass.1"
                  },
                  "claims": [
                    { "path": ["org.multipaz.example.boarding-pass.1", "passenger_name" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "seat_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "flight_number" ] },
                    { "path": ["org.multipaz.example.boarding-pass.1", "departure_time" ] }
                  ]
                }
              ],
              "credential_sets": [
                {
                  "options": [
                    [ "mdl" ],
                    [ "boarding-pass" ]
                  ]
                }
              ]
            }
        """
    case .borderCrossing:
        nil
    case .borderCrossingNoRetain:
        nil
    }
    
    let trustMetadata: TrustMetadata? = switch trustPointType {
    case .utopiaMarketplace:
        TrustMetadata(
            displayName: "Utopia Marketplace",
            displayIcon: utopiaMarketplaceLogo.toByteString(),
            displayIconUrl: nil,
            privacyPolicyUrl: "https://apps.multipaz.org",
            disclaimer: nil,
            testOnly: false,
            extensions: [:]
        )
    case .utopiaMarketplaceNoPrivacyPolicy:
        TrustMetadata(
            displayName: "Utopia Marketplace",
            displayIcon: utopiaMarketplaceLogo.toByteString(),
            displayIconUrl: nil,
            privacyPolicyUrl: nil,
            disclaimer: nil,
            testOnly: false,
            extensions: [:]
        )
    case .multipazIdentityReader:
        TrustMetadata(
            displayName: "Multipaz Identity Reader",
            displayIcon: nil,
            displayIconUrl: "https://apps.multipaz.org/multipaz-logo-400x400.png",
            privacyPolicyUrl: "https://apps.multipaz.org",
            disclaimer: nil,
            testOnly: false,
            extensions: [:]
        )
    case .utopiaAirlines:
        TrustMetadata(
            displayName: "Utopia Airlines",
            displayIcon: utopiaAirlinesLogo.toByteString(),
            displayIconUrl: nil,
            privacyPolicyUrl: "https://apps.multipaz.org",
            disclaimer: nil,
            testOnly: false,
            extensions: [:]
        )
    case .none:
        nil
    }
    
    let readerRootKey = try! await Crypto.shared.createEcPrivateKey(curve: .p256)
    let readerRootCert = try! await MdocUtil.shared.generateReaderRootCertificate(
        readerRootKey: AsymmetricKey.AnonymousExplicit(privateKey: readerRootKey, algorithm: Algorithm.esp256),
        subject: X500Name.companion.fromName(name: "CN=Test Reader Root Key"),
        serial: ASN1Integer.companion.fromRandom(numBits: 128, random: KotlinRandom.companion),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        crlUrl: "https://apps.multipaz.org/crl"
    )
    
    let readerKey = try! await Crypto.shared.createEcPrivateKey(curve: .p256)
    let readerCert = try! await MdocUtil.shared.generateReaderCertificate(
        readerRootKey: AsymmetricKey.X509CertifiedExplicit(
            certChain: X509CertChain(certificates: [readerRootCert]),
            privateKey: readerRootKey,
            algorithm: Algorithm.esp256
        ),
        readerKey: readerKey.publicKey,
        subject: X500Name.companion.fromName(name: "CN=Test Reader Key"),
        dnsName: nil,
        serial: ASN1Integer.companion.fromRandom(numBits: 128, random: KotlinRandom.companion),
        validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
        validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        extensions: [],
        crlUrl: "https://apps.multipaz.org/crl"
    )
    let readerCertChain = X509CertChain(certificates: [readerCert, readerRootCert])
    let requesterIdentity = Iso18013RequesterIdentity(certChain: readerCertChain)
    let requesterIdentities: [RequesterIdentity] = [requesterIdentity]
    
    let readerIdentities: [RequesterIdentity] = switch trustPointType {
    case .utopiaMarketplace:
        requesterIdentities
    case .utopiaMarketplaceNoPrivacyPolicy:
        requesterIdentities
    case .multipazIdentityReader:
        requesterIdentities
    case .utopiaAirlines:
        requesterIdentities
    case .none:
        []
    }
    
    let requester = switch verifierOrigin {
    case .none:
        Requester(requesterIdentities: requesterIdentities, appId: nil, origin: nil)
    case .verifierMultipazOrg:
        Requester(requesterIdentities: requesterIdentities, appId: nil, origin: "https://verifier.multipaz.org")
    case .otherExampleCom:
        Requester(requesterIdentities: requesterIdentities, appId: nil, origin: "https://other.example.com")
    }
    
    let trustedRequesterIdentity: TrustedRequesterIdentity? = if trustMetadata == nil {
        nil
    } else {
        TrustedRequesterIdentity(
            identity: requesterIdentity,
            trustMetadata: trustMetadata!
        )
    }
    
    let source = SimplePresentmentSource.companion.create(
        documentStore: documentStore,
        documentTypeRepository: documentTypeRepository,
        resolveTrustFn: { requester in
            for requesterIdentity in requester.requesterIdentities {
                if (requesterIdentity.certChain.certificates.first!.subject.name == "CN=Encrypted Document Receiver") {
                    if (encryptionTarget != .none) {
                        let trustMetadata = TrustMetadata(
                            displayName: encryptionTarget.rawValue,
                            displayIcon: utopiaCbpLogo.toByteString(),
                            displayIconUrl: nil,
                            privacyPolicyUrl: nil,
                            disclaimer: nil,
                            testOnly: false,
                            extensions: [:]
                        )
                        return TrustedRequesterIdentity(identity: requesterIdentity, trustMetadata: trustMetadata)
                    }
                }
            }
            return nil
        },
        showConsentPromptFn: { requester, trustedRequesterIdentity, presentmentData, preselectedDocuments, onDocumentsInFocus in
            do {
                return try await promptModelSilentConsent(
                    requester: requester,
                    trustedRequesterIdentity: trustedRequesterIdentity,
                    presentmentData: presentmentData,
                    preselectedDocuments: preselectedDocuments,
                    onDocumentsInFocus: { documents in onDocumentsInFocus(documents) }
                )
            } catch {
                print("Consent refused: \(error)")
                return nil
            }
        },
        domainsMdocSignature: ["mdoc"],
        domainsKeyBoundSdJwt: ["sdjwt"]
    )
    
    let transactionDataMap: [String: [TransactionData<AnyObject>]] = switch requestType {
    case .ap2Delegate:
        ap2Request?.toTransactionDataMap(credentialId: "cred1") ?? [:]
    case .payment:
        paymentDocType.cannedRequests.first(where: { cr in cr.id == "payment_transaction" })!.toTransactionDataMap(credentialId: "cred1")
    case .paymentOnlyConf:
        paymentDocType.cannedRequests.first(where: { cr in cr.id == "payment_transaction_only_conf" })!.toTransactionDataMap(credentialId: "cred1")
    default:
        [:]
    }
    
    if dcqlString != nil {
        let verifierIdentities: [VerifierIdentity] = readerIdentities.isEmpty ? [] : [
            VerifierIdentity(
                key: AsymmetricKey.X509CertifiedExplicit(
                    certChain: readerCertChain,
                    privateKey: readerKey,
                    algorithm: Algorithm.esp256
                ),
                clientId: "x509_san_dns:verifier.multipaz.org"
            )
        ]
        let presentmentData = try await ConsentPromptHelper.shared.buildOpenId4VpPresentmentData(
            dcqlString: dcqlString!,
            origin: requester.origin ?? "https://verifier.multipaz.org",
            nonce: "test-nonce-1234",
            source: source,
            transactionDataMap: transactionDataMap,
            requesterIdentities: requester.requesterIdentities,
            verifierIdentities: verifierIdentities
        )
        return RequestData(
            requester: requester,
            presentmentData: presentmentData,
            trustedRequesterIdentity: trustedRequesterIdentity
        )
    }

    var deviceRequest: DeviceRequest? = nil
    if requestType == .borderCrossing || requestType == .borderCrossingNoRetain {
        let intentToRetain = KotlinBoolean(value: requestType == .borderCrossing)
        let sessionTranscript = CborArray.companion.builder()
            .add(item: Simple.companion.NULL)
            .add(item: Simple.companion.NULL)
            .add(item: Bstr(value: "010203".fromHex()))
            .end()!
            .build()
        let documentEncryptionKey = try! await Crypto.shared.createEcPrivateKey(curve: EcCurve.p256)
        let now = Date.now
        let validFrom = Calendar.current.date(byAdding: .hour, value: -1, to: now)!
        let validUntil = Calendar.current.date(byAdding: .hour, value: 1, to: now)!
        let certBuilder = X509Cert.Builder(
            publicKey: documentEncryptionKey.publicKey,
            signingKey: AsymmetricKey.AnonymousExplicit(privateKey: documentEncryptionKey, algorithm: documentEncryptionKey.curve.defaultSigningAlgorithm),
            serialNumber: ASN1Integer(longValue: 1, tag: ASN1IntegerTag.integer.tag),
            subject: X500Name.companion.fromName(name: "CN=Encrypted Document Receiver"),
            issuer: X500Name.companion.fromName(name: "CN=Encrypted Document Receiver"),
            validFrom: validFrom.toKotlinInstant().truncateToWholeSeconds(),
            validUntil: validUntil.toKotlinInstant().truncateToWholeSeconds(),
        )
        certBuilder.includeSubjectKeyIdentifier(value: true)
        certBuilder.setKeyUsage(keyUsage: [X509KeyUsage.keyCertSign])
        certBuilder.setBasicConstraints(ca: true, pathLenConstraint: nil)
        let documentEncryptionKeyCertification = try! await certBuilder.build()
        let drBuilder = DeviceRequest.Builder(
            sessionTranscript: sessionTranscript,
            deviceRequestInfo: nil,
            version: nil
        )
        drBuilder.addDocRequest(
            docType: PhotoID.shared.PHOTO_ID_DOCTYPE,
            nameSpaces: [
                PhotoID.shared.ISO_23220_2_NAMESPACE: [
                    "given_name": intentToRetain,
                    "family_name": intentToRetain,
                    "portrait": intentToRetain,
                ]
            ],
            docRequestInfo: nil
        )
        drBuilder.addDocRequest(
            docType: PhotoID.shared.PHOTO_ID_DOCTYPE,
            nameSpaces: [
                PhotoID.shared.DATAGROUPS_NAMESPACE: [
                    "sod": intentToRetain,
                    "dg1": intentToRetain,
                    "dg2": intentToRetain,
                ]
            ],
            docRequestInfo: DocRequestInfo(
                alternativeDataElements: [],
                issuerIdentifiers: [],
                uniqueDocSetRequired: nil,
                maximumResponseSize: nil,
                zkRequest: nil,
                docResponseEncryption: try! EncryptionParameters.companion.fromValues(
                    recipientPublicKey: documentEncryptionKey.publicKey,
                    recipientCertificates: [ X509CertChain(certificates: [ documentEncryptionKeyCertification ]) ],
                    nonce: nil,
                    matchSameDocuments: nil,
                    otherInfo: [:]
                ),
                docFormat: nil,
                dataElementIdentifierMapping: [:],
                transactionData: nil,
                nonKeyBoundSupported: nil,
                otherInfo: [:])
        )
        drBuilder.setDeviceRequestInfo(
            deviceRequestInfo: DeviceRequestInfo.companion.fromValues(
                useCases: [
                    UseCase(
                        mandatory: true,
                        documentSets: [
                            DocumentSet(
                                docRequestIds: [0, 1]
                            )
                        ],
                        purposeHints: [:]
                    )
                ],
                otherInfo: [:]
            )
        )
        deviceRequest = drBuilder.build()
    }
    
    let presentmentData = try! await deviceRequest!.execute(
        presentmentSource: source,
        keyAgreementPossible: [],
        requesterIdentities: requester.requesterIdentities,
        atTime: KotlinClockCompanion.shared.getSystem().now(),
        appId: nil,
        origin: nil
    )
    return RequestData(
        requester: requester,
        presentmentData: presentmentData,
        trustedRequesterIdentity: trustedRequesterIdentity
    )
}

private func addCredentialsForOpenID4VPComplexExample(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    try await addCredPid(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
    try await addCredPidMax(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
    try await addCredOtherPid(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
    try await addCredPidReduced1(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
    try await addCredPidReduced2(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
    try await addCredCompanyRewards(
        documentStore: documentStore,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

private func addCredPid(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    let claims: [String: Any] = [
        "given_name": "Erika",
        "family_name": "Mustermann",
        "address": [
            "street_address": "Sample Street 123"
        ]
    ]
    
    let _ = try await documentStore.provisionSdJwtVc(
        displayName: "my-pid",
        vct: "https://credentials.example.com/identity_credential",
        claims: claims,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

private func addCredPidMax(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    let claims: [String: Any] = [
        "given_name": "Max",
        "family_name": "Mustermann",
        "address": [
            "street_address": "Sample Street 456"
        ]
    ]
    
    let _ = try await documentStore.provisionSdJwtVc(
        displayName: "my-pid-max",
        vct: "https://credentials.example.com/identity_credential",
        claims: claims,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

private func addCredOtherPid(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    let claims: [String: Any] = [
        "given_name": "Erika",
        "family_name": "Mustermann",
        "address": [
            "street_address": "Sample Street 123"
        ]
    ]
    
    let _ = try await documentStore.provisionSdJwtVc(
        displayName: "my-other-pid",
        vct: "https://othercredentials.example/pid",
        claims: claims,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

private func addCredPidReduced1(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    let claims: [String: Any] = [
        "given_name": "Erika",
        "family_name": "Mustermann"
    ]
    
    let _ = try await documentStore.provisionSdJwtVc(
        displayName: "my-pid-reduced1",
        vct: "https://credentials.example.com/reduced_identity_credential",
        claims: claims,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

private func addCredPidReduced2(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    let claims: [String: Any] = [
        "postal_code": 90210,
        "locality": "Beverly Hills",
        "region": "Los Angeles Basin"
    ]
    
    let _ = try await documentStore.provisionSdJwtVc(
        displayName: "my-pid-reduced2",
        vct: "https://cred.example/residence_credential",
        claims: claims,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

private func addCredCompanyRewards(
    documentStore: DocumentStore,
    secureArea: SecureArea,
    signedAt: Date,
    validFrom: Date,
    validUntil: Date,
    dsKey: AsymmetricKey
) async throws {
    let claims: [String: Any] = [
        "rewards_number": 24601
    ]
    
    let _ = try await documentStore.provisionSdJwtVc(
        displayName: "my-reward-card",
        vct: "https://company.example/company_rewards",
        claims: claims,
        secureArea: secureArea,
        signedAt: signedAt,
        validFrom: validFrom,
        validUntil: validUntil,
        dsKey: dsKey
    )
}

// MARK: - DocumentStore Extension

extension DocumentStore {
    
    fileprivate func provisionSdJwtVc(
        displayName: String,
        vct: String,
        claims: [String: Any],
        secureArea: SecureArea,
        signedAt: Date,
        validFrom: Date,
        validUntil: Date,
        dsKey: AsymmetricKey
    ) async throws -> MultipazDocument {
        
        let document = try await self.createDocument(
            displayName: displayName,
            typeDisplayName: vct,
            cardArt: nil,
            issuerLogo: nil,
            authorizationData: nil,
            appData: nil,
            created: Date.now.toKotlinInstant(),
            readerIdentifiers: [],
            metadata: nil,
            openID4VCIClaimDescriptions: []
        )
        
        let credential = try await KeyBoundSdJwtVcCredential.Companion.shared.create(
            document: document,
            asReplacementForIdentifier: nil,
            domain: "sdjwt",
            secureArea: secureArea,
            vct: vct,
            createKeySettings: SoftwareCreateKeySettings.Builder().build(),
            otherVcts: []
        )

        let nonSdClaims: [String: Any] = [
            "iss": "https://example-issuer.com",
            "vct": credential.vct,
            "iat": signedAt.toKotlinInstant().epochSeconds,
            "nbf": validFrom.toKotlinInstant().epochSeconds,
            "exp": validUntil.toKotlinInstant().epochSeconds
        ]
        
        let keyInfo = try await credential.secureArea.getKeyInfo(alias: credential.alias)
        let sdJwt = try await SdJwt.Companion.shared.create(
            issuerKey: dsKey,
            kbKey: keyInfo.publicKey,
            claims: String(
                data: try JSONSerialization.data(withJSONObject: claims, options: []),
                encoding: .utf8
            )!,
            nonSdClaims: String(
                data: try JSONSerialization.data(withJSONObject: nonSdClaims, options: []),
                encoding: .utf8
            )!,
            digestAlgorithm: Algorithm.sha256,
            random: KotlinRandom.companion,
            saltSizeNumBits: 128,
            creationTime: KotlinInstant.companion.DISTANT_PAST,
            expiresIn: nil,
            type: "dc+sd-jwt"
        )
        
        try await credential.certify(
            issuerProvidedAuthenticationData:
                ByteStringBuilder(initialCapacity: 0)
                .appendString(string: sdJwt.compactSerialization)
                .toByteString()
        )
        return document
    }
}
