import SwiftUI
import Multipaz

struct ContentView: View {
    @State private var viewModel = ViewModel()
    
    @State private var qrCode: UIImage? = nil
    
    @State private var provisioningIsActive: Bool = false

    var body: some View {
        ZStack {
            NavigationStack(path: $viewModel.path) {
                VStack {
                    if (viewModel.isLoading) {
                        VStack {
                            ProgressView()
                        }
                    } else {
                        StartScreen()
                    }
                }
                .navigationDestination(for: Destination.self) { destination in
                    switch destination {
                    case .startScreen: StartScreen()
                    case .aboutScreen: AboutScreen()
                    case .documentStoreScreen: DocumentStoreScreen()
                    case .documentScreen(let documentId): DocumentScreen(documentId: documentId)
                    case .verticalCardListScreen(let focusedDocumentId, let animateListTransitions):
                        VerticalCardListScreen(focusedDocumentId: focusedDocumentId, animateListTransitions: animateListTransitions)
                    case .credentialScreen(documentId: let documentId, credentialId: let credentialId):
                        CredentialScreen(documentId: documentId, credentialId: credentialId)
                    case .claimsScreen(documentId: let documentId, credentialId: let credentialId):
                        ClaimsScreen(documentId: documentId, credentialId: credentialId)
                    case .consentPromptScreen: ConsentPromptScreen()
                    case .passphrasePromptScreen: PassphrasePromptScreen()
                    case .faceMatcherPromptScreen: FaceMatcherPromptScreen()
                    case .iso18013ProximityPresentmentScreen: Iso18013ProximityPresentmentScreen()
                    case .certificateViewerScreen(let certificates): CertificateViewerScreen(certificates: certificates)
                    case .certificateExamplesScreen: CertificateExamplesScreen()
                    case .floatingItemListScreen: FloatingItemListScreen()
                    case .fakeIssuerApprovalScreen(let capturedImages): FakeIssuerApprovalScreen(capturedImages: capturedImages)
                    }
                }
                .sheet(
                    isPresented: $provisioningIsActive,
                    onDismiss: {
                        print("Canceling provisioning")
                        viewModel.provisioningModel.cancel()
                    }
                ) {
                    NavigationStack {
                        VStack {
                            ProvisioningView(
                                provisioningModel: viewModel.provisioningModel,
                                waitForRedirectLinkInvocation: { state in
                                    return await viewModel.provisioningSupport.waitForAppLinkInvocation(state: state)
                                }
                            )
                        }
                        .navigationTitle("Provisioning")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .topBarTrailing) {
                                Button {
                                    viewModel.provisioningModel.cancel()
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundStyle(.gray)
                                }
                            }
                        }
                    }
                }
            }
            PromptDialogs(promptModel: viewModel.promptModel)
            if viewModel.isReaderQrTransacting || viewModel.readerQrStatusMessage != nil {
                VStack {
                    Spacer()
                    HStack(spacing: 12) {
                        if viewModel.isReaderQrTransacting {
                            ProgressView()
                        }
                        if let message = viewModel.readerQrStatusMessage {
                            Text(message)
                                .font(.subheadline)
                        }
                        if viewModel.isReaderQrTransacting {
                            Button("Cancel") {
                                viewModel.cancelReaderQrPresentment()
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding()
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                    .shadow(radius: 8)
                    .padding()
                }
            }
        }
        .environment(viewModel)
        .onAppear {
            Task {
                await viewModel.load()
                for await newState in viewModel.provisioningModel.state {
                    if newState is ProvisioningModel.Idle {
                        provisioningIsActive = false
                    } else {
                        provisioningIsActive = true
                    }
                }
            }
        }
        .onOpenURL { url in
            print("handling \(url)")
            if url.isFileURL {
                if url.pathExtension.lowercased() == "mpzpass" {
                    processMpzPass(url: url)
                } else {
                    print("Unhandled file extension: \(url.pathExtension)")
                }
                return
            } else if url.absoluteString.starts(with: "openid-credential-offer://") ||
                url.absoluteString.starts(with: "haip-vci://") {
                Task {
                    //await viewModel.provisioningSupport.processAppLinkInvocation(
                    //    url: url.absoluteString
                    //)
                    viewModel.provisioningModel.launchOpenID4VCIProvisioning(
                        offerUri: url.absoluteString,
                        clientPreferences: viewModel.provisioningSupport.getOpenID4VCIClientPreferences(),
                        backend: viewModel.provisioningSupport.getOpenID4VCIBackend(),
                        appData: nil,
                        origin: nil,
                        credentialId: nil
                    )
                }
            } else if url.absoluteString.hasPrefix(ReaderEngagement.companion.QR_URI_PREFIX) {
                viewModel.handleReaderQrUri(url.absoluteString)
            } else {
                print("Unhandled URL \(url)")
            }
        }
    }
    
    func processMpzPass(url: URL) {
        Task {
            guard url.startAccessingSecurityScopedResource() else {
                print("Error: Permission denied to access the mpzpass file at \(url.lastPathComponent)")
                return
            }
            
            defer {
                url.stopAccessingSecurityScopedResource()
            }

            do {
                let fileData = try Data(contentsOf: url)
                let dataItem = try Cbor.shared.decode(encodedCbor: fileData.toByteString())
                let mpzPass = try await MpzPass.companion.fromDataItem(
                    dataItem: dataItem,
                    disableSignatureVerification: false,
                    maxDecompressedSize: MpzPass.companion.DEFAULT_MAX_DECOMPRESSED_SIZE
                )
                let document = try await viewModel.documentStore.importMpzPass(
                    mpzPass: mpzPass,
                    isoMdocDomain: "mdoc",
                    sdJwtVcDomain: "sdjwt",
                    keylessSdJwtVcDomain: "sdjwt",
                    keylessIsoMdocDomain: "mdoc_keyless"
                )
                // TODO: use returned document and navigate to that screen
                viewModel.path.append(Destination.documentStoreScreen)
            } catch {
                print("Error reading mpzpass file: \(error.localizedDescription)")
            }
        }

    }
}
