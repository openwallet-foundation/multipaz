package org.multipaz.presentment

import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.document.Document
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.checkTransactionsPresentable
import org.multipaz.eventlogger.EventPresentmentData
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.devicesigned.DeviceNamespaces
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.Iso18015ResponseException
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.transport.MdocTransportClosedException
import org.multipaz.mdoc.util.MAX_MDL_AGE_OVER_ELEMENTS
import org.multipaz.mdoc.util.isMdlAgeOverElement
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.OpenID4VP.processTransactions
import org.multipaz.prompt.PromptModel
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.prompt.showFaceMatcherPrompt
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.RequestedClaim
import org.multipaz.request.Requester
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.securearea.buildPreloadedKeyUnlockDataProvider
import org.multipaz.util.Logger
import org.multipaz.util.toBase64Url
import org.multipaz.util.zlibDeflate
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant

private const val TAG = "mdocPresentment"


/**
 * Obtains user consent for ISO mdoc presentment according to ISO/IEC 18013-5:2021.
 *
 * @param deviceRequest The device request.
 * @param source the source of truth used for presentment.
 * @param keyAgreementPossible the list of curves for which key agreement is possible.
 * @param requesterAppId the appId if an app is making the request or `null`.
 * @param requesterOrigin the origin or `null`.
 * @param preselectedDocuments the list of documents the user may have preselected earlier or the
 *   empty list if the user didn't preselect.
 * @param onWaitingForUserInput called when waiting for input from the user (consent or authentication)
 * @param onDocumentsInFocus called with the documents currently selected for the user, including when
 *   first shown. If the user selects a different set of documents in the prompt, this will be called again.
 * @return a [PresentmentSelection] containing the user's selection.
 * @throws PresentmentCanceledException if the user canceled in a consent prompt.
 * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
 * @throws TransactionDataRendererNotAvailableException if [presentmentData] holds a transaction type
 *   with no renderer in [source]'s transaction data renderer repository.
 * @throws IllegalStateException if an unexpected error occurs while evaluating the request.
 */
@Throws(
    CancellationException::class,
    IllegalStateException::class,
    PresentmentCanceledException::class,
    PresentmentCannotSatisfyRequestException::class,
    TransactionDataRendererNotAvailableException::class
)
suspend fun mdocPresentmentObtainConsent(
    deviceRequest: DeviceRequest,
    source: PresentmentSource,
    keyAgreementPossible: List<EcCurve> = emptyList(),
    requesterAppId: String? = null,
    requesterOrigin: String? = null,
    preselectedDocuments: List<Document> = emptyList(),
    onWaitingForUserInput: () -> Unit = {},
    onDocumentsInFocus: (documents: List<Document>) -> Unit = {}
): PresentmentSelection {
    val presentmentData = try {
        deviceRequest.execute(
            presentmentSource = source,
            keyAgreementPossible = keyAgreementPossible,
            appId = requesterAppId,
            origin = requesterOrigin,
        )
    } catch (e: Iso18015ResponseException) {
        throw PresentmentCannotSatisfyRequestException("Error satisfying the request", e)
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        throw IllegalStateException("Error satisfying request", e)
    }
    val requester = Requester(
        requesterIdentities = deviceRequest.getRequesterIdentities(),
        appId = requesterAppId,
        origin = requesterOrigin,
    )
    onWaitingForUserInput()
    val trustedRequesterIdentity = source.resolveTrust(requester)
    val selection = source.showConsentPrompt(
        requester = requester,
        trustedRequesterIdentity = trustedRequesterIdentity,
        presentmentData = presentmentData,
        preselectedDocuments = preselectedDocuments,
        onDocumentsInFocus = onDocumentsInFocus
    )
    if (selection == null) {
        throw PresentmentCanceledException("User canceled consent prompt")
    }
    selection.resolvedSource = source
    selection.resolvedDeviceRequest = deviceRequest
    selection.resolvedRequester = requester
    selection.resolvedTrustedRequesterIdentity = trustedRequesterIdentity
    return selection
}

/**
 * Authenticates the user for credentials in a [PresentmentSelection] and preloads their unlock data.
 *
 * @param selection The [PresentmentSelection] obtained from consent.
 * @return A [KeyUnlockDataProvider] containing preloaded unlock data for the credentials in [selection].
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws IllegalStateException if an unexpected state error occurs during authentication.
 */
@Throws(
    AuthenticationFailedException::class,
    CancellationException::class,
    IllegalStateException::class
)
suspend fun mdocPresentmentAuthenticateUser(
    selection: PresentmentSelection
): KeyUnlockDataProvider {
    return buildPreloadedKeyUnlockDataProvider {
        add(selection.preloadedKeyUnlockData)
        val alreadyUnlocked = selection.preloadedKeyUnlockData
            .map { it.secureArea to it.alias }
            .toSet()
        for (match in selection.matches) {
            if (match.credential is SecureAreaBoundCredential) {
                val credential = match.credential
                if ((credential.secureArea to credential.alias) in alreadyUnlocked) {
                    continue
                }
                val keyUnlockDataList = try {
                    credential.secureArea.unlockKey(
                        alias = credential.alias,
                        unlockReason = PresentmentUnlockReason(credential)
                    )
                } catch (e: KeyLockedException) {
                    throw AuthenticationFailedException("User authentication failed", e)
                }
                add(keyUnlockDataList)
            }
        }
    }
}

/**
 * Performs face matching for credentials in [selection] according to the wallet policy.
 *
 * For each credential in [selection], [PresentmentSource.getFaceMatchingMode] is queried.
 * If face matching is determined to be required, the user is prompted to perform face matching
 * against the credential's reference portrait.
 *
 * @param selection The [PresentmentSelection] obtained from consent.
 * @param source The source of truth used for presentment.
 * @param onWaitingForUserInput Called when waiting for input from the user (such as face matching).
 * @return A list of [Credential] instances for which face matching was performed and succeeded.
 * @throws CancellationException if the coroutine was canceled.
 * @throws FaceNotMatchedException if face matching failed or was canceled.
 * @throws IllegalStateException if an unexpected error occurred.
 */
@Throws(
    CancellationException::class,
    FaceNotMatchedException::class,
    IllegalStateException::class
)
suspend fun mdocPerformFaceMatching(
    selection: PresentmentSelection,
    source: PresentmentSource,
    onWaitingForUserInput: () -> Unit = {},
): List<Credential> {
    val matchedCredentials = mutableListOf<Credential>()
    val matchedPortraits = mutableSetOf<ByteString>()

    for (match in selection.matches) {
        if (!match.faceMatchNeeded) {
            continue
        }

        val credential = match.credential

        if (credential !is MdocCredential) {
            throw FaceNotMatchedException("Credential of type ${credential::class} does not support mdoc face matching")
        }

        val documentType = source.documentTypeRepository.getDocumentTypeForMdoc(credential.docType)
            ?: credential.document.getDocumentType()
        val peData = credential.document.portraitEquivalenceData ?: documentType?.mdocDocumentType?.supportsPortraitImageEquivalence
            ?: throw FaceNotMatchedException("Credential docType '${credential.docType}' does not support portrait image equivalence")
        val issuerSignedItem = credential.issuerNamespaces.data[peData.namespace]?.get(peData.dataElementName)
            ?: throw FaceNotMatchedException("Portrait data element '${peData.dataElementName}' not found in namespace '${peData.namespace}'")
        val referencePortrait = issuerSignedItem.dataElementValue.asBstr

        if (!matchedPortraits.contains(referencePortrait)) {
            val faceMatcher = source.getFaceMatcher()
                ?: throw FaceNotMatchedException("No face matcher available")
            val promptModel = try {
                PromptModel.get()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw FaceNotMatchedException("PromptModel not available for face matching", e)
            }
            onWaitingForUserInput()
            val matched = try {
                promptModel.showFaceMatcherPrompt(
                    matcher = faceMatcher,
                    referencePortrait = referencePortrait
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw FaceNotMatchedException("Error displaying face matcher prompt", e)
            }
            if (!matched) {
                throw FaceNotMatchedException("Face matching failed or was canceled")
            }
            matchedPortraits.add(referencePortrait)
        }

        matchedCredentials.add(credential)
    }

    return matchedCredentials
}

/**
 * Generates the ISO mdoc presentment response given a user's [PresentmentSelection].
 *
 * @param selection The [PresentmentSelection] obtained from consent.
 * @param deviceRequest The device request.
 * @param eReaderKey The ephemeral reader key, if available.
 * @param sessionTranscript the session transcript.
 * @param source the source of truth used for presentment.
 * @param requesterAppId the appId if an app is making the request or `null`.
 * @param requesterOrigin the origin or `null`.
 * @param creationTime the time to use for `creationTime` when presenting credentials such as SD-JWT+KB VCs.
 * @param faceMatchedCredentials the list of credentials for which face matching was performed and succeeded.
 * @return a [Iso18013Response] containing [DeviceResponse] and [EventPresentmentData].
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws IllegalStateException if the selection, credential type, or transaction state is invalid.
 */
@Throws(
    AuthenticationFailedException::class,
    CancellationException::class,
    IllegalStateException::class
)
suspend fun mdocPresentmentGenerateResponse(
    selection: PresentmentSelection,
    deviceRequest: DeviceRequest,
    eReaderKey: EcPublicKey?,
    sessionTranscript: DataItem,
    source: PresentmentSource,
    requesterAppId: String? = null,
    requesterOrigin: String? = null,
    creationTime: Instant = Clock.System.now(),
    faceMatchedCredentials: List<Credential> = emptyList(),
): Iso18013Response {
    val (response, _) = mdocPresentmentGenerateResponseInternal(
        selection = selection,
        deviceRequest = deviceRequest,
        eReaderKey = eReaderKey,
        sessionTranscript = sessionTranscript,
        source = source,
        requesterAppId = requesterAppId,
        requesterOrigin = requesterOrigin,
        creationTime = creationTime,
        faceMatchedCredentials = faceMatchedCredentials,
        deferStateCommit = false,
    )
    return response
}

internal suspend fun mdocPresentmentGenerateResponseInternal(
    selection: PresentmentSelection,
    deviceRequest: DeviceRequest,
    eReaderKey: EcPublicKey?,
    sessionTranscript: DataItem,
    source: PresentmentSource,
    requesterAppId: String? = null,
    requesterOrigin: String? = null,
    creationTime: Instant = Clock.System.now(),
    faceMatchedCredentials: List<Credential> = emptyList(),
    deferStateCommit: Boolean = false,
): Pair<Iso18013Response, suspend () -> Unit> {
    val genStartTime = Clock.System.now()
    val cachedRequester = selection.resolvedRequester
    val canReuseSameDeviceRequest = selection.resolvedSource === source &&
        selection.resolvedDeviceRequest === deviceRequest &&
        cachedRequester != null &&
        cachedRequester.appId == requesterAppId &&
        cachedRequester.origin == requesterOrigin
    val requester = if (canReuseSameDeviceRequest) {
        cachedRequester
    } else {
        Requester(
            requesterIdentities = deviceRequest.getRequesterIdentities(),
            appId = requesterAppId,
            origin = requesterOrigin,
        )
    }
    val trustedRequesterIdentity = if (
        canReuseSameDeviceRequest ||
        (selection.resolvedSource === source && cachedRequester == requester)
    ) {
        selection.resolvedTrustedRequesterIdentity
    } else {
        source.resolveTrust(requester)
    }

    val credentialsPresented = mutableListOf<Credential>()
    lateinit var eventData: EventPresentmentData

    val useExtendedRequestProcessing = deviceRequest.deviceRequestInfo?.useCases?.isNotEmpty() == true
    val responseVersion = if (useExtendedRequestProcessing) "1.1" else "1.0"
    val includeDocRequestIds = responseVersion.mdocVersionCompareTo("1.1") >= 0
    val selectedDocsByRequestId = selection.matches.groupBy(
        keySelector = { (it.source as PresentmentCredentialMatchSourceIso18013).docRequest.docRequestId },
        valueTransform = { it.credential.document.identifier }
    )
    for (match in selection.matches) {
        val src = match.source as PresentmentCredentialMatchSourceIso18013
        val dr = deviceRequest.docRequests.getOrNull(src.docRequest.docRequestId) ?: src.docRequest
        dr.docRequestInfo?.docResponseEncryption?.matchSameDocuments?.let { targetId ->
            val targetDocIds = selectedDocsByRequestId[targetId]
            val srcDocIds = selectedDocsByRequestId[dr.docRequestId]
            if (targetDocIds.isNullOrEmpty() || srcDocIds.isNullOrEmpty() || srcDocIds.toSet() != targetDocIds.toSet()) {
                throw Iso18015ResponseException(
                    "DocRequest ${dr.docRequestId} violates matchSameDocuments=$targetId"
                )
            }
        }
    }
    val deviceResponse = try {
        buildDeviceResponse(
            sessionTranscript = sessionTranscript,
            status = DeviceResponse.STATUS_OK,
            version = responseVersion,
            eReaderKey = eReaderKey,
        ) {
        var totalMdlAgeOverReturned = 0
        for (match in selection.matches) {
            match.source as PresentmentCredentialMatchSourceIso18013
            val docRequest = deviceRequest.docRequests.getOrNull(match.source.docRequest.docRequestId)
                ?: match.source.docRequest
            val docRequestIds = if (includeDocRequestIds) listOf(docRequest.docRequestId) else null
            val effectiveRequestedClaims = match.claims.keys.filter { reqClaim ->
                if (reqClaim is MdocRequestedClaim &&
                    isMdlAgeOverElement(reqClaim.docType, reqClaim.namespaceName, reqClaim.dataElementName)
                ) {
                    if (totalMdlAgeOverReturned >= MAX_MDL_AGE_OVER_ELEMENTS) {
                        false
                    } else {
                        totalMdlAgeOverReturned++
                        true
                    }
                } else {
                    true
                }
            }
            val zkRequested = docRequest.docRequestInfo?.zkRequest != null

            var zkSystemMatch: ZkSystem? = null
            var zkSystemSpec: ZkSystemSpec? = null
            if (zkRequested) {
                val requesterSupportedZkSpecs = docRequest.docRequestInfo.zkRequest.systemSpecs
                val zkSystemRepository = source.zkSystemRepository
                if (zkSystemRepository != null) {
                    // Group specs by ZK system (preserving requester system preference order) so
                    // each ZkSystem can pick its best matching spec (e.g., highest circuit version).
                    for ((systemName, specsForSystem) in requesterSupportedZkSpecs.groupBy { it.system }) {
                        val zkSystem = zkSystemRepository.lookup(systemName) ?: continue
                        val matchingZkSystemSpec = zkSystem.getMatchingSystemSpec(
                            zkSystemSpecs = specsForSystem,
                            requestedClaims = effectiveRequestedClaims
                        )
                        if (matchingZkSystemSpec != null) {
                            zkSystemMatch = zkSystem
                            zkSystemSpec = matchingZkSystemSpec
                            break
                        }
                    }
                }
            }

            val zkRequired = docRequest.docRequestInfo?.zkRequest?.zkRequired == true ||
                docRequest.docRequestInfo?.docFormat == "mso_mdoc_zk"
            if (zkRequired && (zkSystemMatch == null || zkSystemSpec == null)) {
                throw Iso18015ResponseException(
                    "ZK proof is required by DocRequest ${docRequest.docRequestId} but no compatible ZkSystemSpec was found"
                )
            }
            if (zkRequested && zkSystemSpec == null) {
                Logger.w(TAG, "Reader requested ZK proof but no compatible ZkSpec was found.")
            }

            // The session transcript to use depends on whether the response is to be encrypted
            val sessionTranscriptToUse = docRequest.docRequestInfo?.docResponseEncryption?.let {
                try {
                    it.validateCertificateChains(atTime = creationTime)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw Iso18015ResponseException("Invalid docResponseEncryption certificate chain", e)
                }
                EncryptedDocuments.buildSessionTranscript(
                    originalSessionTranscript = sessionTranscript,
                    encryptionParameters = it
                )
            } ?: sessionTranscript

            when (match.credential) {
                is MdocCredential -> {
                    val document = MdocDocument.fromPresentment(
                        sessionTranscript = sessionTranscriptToUse,
                        eReaderKey = if (docRequest.docRequestInfo?.docResponseEncryption != null) null else eReaderKey,
                        credential = match.credential,
                        requestedClaims = effectiveRequestedClaims.filterIsInstance<MdocRequestedClaim>(),
                        deviceNamespaces = computeDeviceNamespaces(match, faceMatchedCredentials),
                        errors = mapOf(),
                        docRequestIds = docRequestIds,
                    )

                    if (zkSystemMatch != null) {
                        if (Logger.isDebugEnabled) {
                            Logger.dCbor(TAG, "Generating ZKP proof for document", document.toDataItem())
                        }
                        val zkDocument = zkSystemMatch.generateProof(
                            zkSystemSpec = zkSystemSpec!!,
                            document = document,
                            sessionTranscript = sessionTranscriptToUse
                        ).copy(
                            docRequestIds = listOf(docRequest.docRequestId)
                        )
                        docRequest.docRequestInfo?.docResponseEncryption?.let { encryptionParameters ->
                            addEncryptedDocuments(
                                encryptionParameters = encryptionParameters,
                                docRequestIds = listOf(docRequest.docRequestId)
                            ) {
                                addZkDocument(zkDocument)
                            }
                        } ?: addZkDocument(zkDocument)
                    } else {
                        docRequest.docRequestInfo?.docResponseEncryption?.let { encryptionParameters ->
                            addEncryptedDocuments(
                                encryptionParameters = encryptionParameters,
                                docRequestIds = listOf(docRequest.docRequestId)
                            ) {
                                addDocument(document)
                            }
                        } ?: addDocument(document)
                    }
                }
                is KeyBoundSdJwtVcCredential -> {
                    val sessionTranscriptToUseBytes = Tagged(
                        tagNumber = Tagged.ENCODED_CBOR,
                        taggedItem = Bstr(Cbor.encode(sessionTranscriptToUse))
                    )
                    // Per ISO/IEC 18013-5 Second Edition Annex H.2, both `nonce` and `aud` in the
                    // Key Binding JWT are `base64url(SHA-256(SessionTranscriptBytes))`.
                    val sessionTranscriptHash = Crypto.digest(
                        Algorithm.SHA256,
                        Cbor.encode(sessionTranscriptToUseBytes)
                    ).toBase64Url()
                    val sdJwtVc = SdJwt.fromCompactSerialization(match.credential.issuerProvidedData.decodeToString())
                    val pathsToDisclose = match.claims.map { (requestedClaim, _) ->
                        requestedClaim as MdocRequestedClaim
                        check(requestedClaim.namespaceName == "_") {
                            "Expected _ for namespace, got ${requestedClaim.namespaceName}"
                        }
                        val path = docRequest.docRequestInfo?.dataElementIdentifierMapping[requestedClaim.dataElementName]
                        check(path != null) {
                            "No path for data element ${requestedClaim.dataElementName}"
                        }
                        path
                    }
                    val filteredSdJwtVc = sdJwtVc.filter(pathsToDisclose)
                    // An SD-JWT+KB, or a Delegated SD-JWT if a transaction asks for a delegation.
                    val delegation = requestedSdJwtDelegation(
                        match.credential,
                        match.transactionData,
                        match.transactionUserInput
                    )
                    val transactionResponse = processTransactions(
                        credential = match.credential,
                        transactionData = match.transactionData,
                        docRequestId = docRequest.docRequestId,
                        transactionUserInput = match.transactionUserInput
                    )
                    val presentation = filteredSdJwtVc.presentOrDelegate(
                        delegation = delegation,
                        signingKey = AsymmetricKey.AnonymousSecureAreaBased(
                            alias = match.credential.alias,
                            secureArea = match.credential.secureArea,
                            keyInfo = match.credential.secureArea.getKeyInfo(match.credential.alias),
                            unlockReason = PresentmentUnlockReason(match.credential),
                        ),
                        nonce = sessionTranscriptHash,
                        audience = sessionTranscriptHash,
                        creationTime = creationTime
                    ) {
                        if (!match.transactionData.isEmpty()) {
                            for ((key, response) in transactionResponse) {
                                put(key, response)
                            }
                        }
                    }
                    val otherDocument = OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = presentation.encodeToByteString().zlibDeflate(),
                        docRequestIds = listOf(docRequest.docRequestId),
                    )
                    docRequest.docRequestInfo?.docResponseEncryption?.let { encryptionParameters ->
                        addEncryptedDocuments(
                            encryptionParameters = encryptionParameters,
                            docRequestIds = listOf(docRequest.docRequestId)
                        ) {
                            addOtherDocument(otherDocument)
                        }
                    } ?: addOtherDocument(otherDocument)
                }
                is KeylessSdJwtVcCredential -> {
                    check(match.transactionData.isEmpty()) {
                        "Transaction data is not supported for keyless SD-JWT credentials"
                    }
                    val sdJwtVc = SdJwt.fromCompactSerialization(match.credential.issuerProvidedData.decodeToString())
                    val pathsToDisclose = match.claims.map { (requestedClaim, _) ->
                        requestedClaim as MdocRequestedClaim
                        check(requestedClaim.namespaceName == "_") {
                            "Expected _ for namespace, got ${requestedClaim.namespaceName}"
                        }
                        val path = docRequest.docRequestInfo?.dataElementIdentifierMapping?.get(
                            requestedClaim.dataElementName
                        )
                        check(path != null) {
                            "No path for data element ${requestedClaim.dataElementName}"
                        }
                        path
                    }
                    val filteredSdJwtVc = sdJwtVc.filter(pathsToDisclose)
                    val otherDocument = OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = filteredSdJwtVc.compactSerialization.encodeToByteString().zlibDeflate(),
                        docRequestIds = listOf(docRequest.docRequestId),
                    )
                    docRequest.docRequestInfo?.docResponseEncryption?.let { encryptionParameters ->
                        addEncryptedDocuments(
                            encryptionParameters = encryptionParameters,
                            docRequestIds = listOf(docRequest.docRequestId)
                        ) {
                            addOtherDocument(otherDocument)
                        }
                    } ?: addOtherDocument(otherDocument)
                }
                else -> throw IllegalStateException("No support for presenting credential of type ${match.credential.credentialType}")
            }

            credentialsPresented.add(match.credential)
        }

        eventData = EventPresentmentData.fromPresentmentSelection(
            selection = selection,
            requester = requester,
            trustedRequesterIdentity = trustedRequesterIdentity,
        )
        }
    } catch (e: KeyLockedException) {
        throw AuthenticationFailedException("User authentication failed", e)
    }

    val minMaxResponseSize = selection.matches.mapNotNull { match ->
        val src = match.source as PresentmentCredentialMatchSourceIso18013
        val dr = deviceRequest.docRequests.getOrNull(src.docRequest.docRequestId) ?: src.docRequest
        dr.docRequestInfo?.maximumResponseSize
    }.minOrNull()
    if (minMaxResponseSize != null) {
        val encodedSize = Cbor.encode(deviceResponse.toDataItem()).size.toLong()
        if (encodedSize > minMaxResponseSize) {
            throw Iso18015ResponseException(
                "DeviceResponse size ($encodedSize bytes) exceeds maximumResponseSize ($minMaxResponseSize bytes)"
            )
        }
    }

    val commitState: suspend () -> Unit = {
        for (credential in credentialsPresented) {
            credential.increaseUsageCount()
        }
        if (selection.matches.isNotEmpty()) {
            source.requesterHistory?.recordShare(
                requester = requester,
                trustedRequesterIdentity = trustedRequesterIdentity,
            )
        }
    }
    if (!deferStateCommit) {
        commitState()
    }
    if (Logger.isDebugEnabled) {
        Logger.dCbor(TAG, "DeviceResponse", deviceResponse.toDataItem())
    }
    val response = Iso18013Response(
        deviceResponse = deviceResponse,
        eventData = eventData,
        durationResponseGeneration = Clock.System.now() - genStartTime,
    )
    return Pair(response, commitState)
}

/**
 * Present ISO mdoc credentials according to ISO/IEC 18013-5:2021.
 *
 * If the application needs to separate obtaining consent, user authentication, face matching, and response generation
 * (for example, arming the wallet so the user can deliver the response via an NFC tap later), it can use
 * [mdocPresentmentObtainConsent], [mdocPresentmentAuthenticateUser], [mdocPerformFaceMatching], and
 * [mdocPresentmentGenerateResponse] directly:
 *
 * ```kotlin
 * // Step 1: Obtain consent from user
 * val selection = mdocPresentmentObtainConsent(deviceRequest, source, ...)
 *
 * // Step 2: Perform user authentication and obtain key unlock data
 * val keyUnlockDataProvider = mdocPresentmentAuthenticateUser(selection)
 *
 * // Step 3: Perform face matching if needed
 * val faceMatchedCredentials = mdocPerformFaceMatching(selection, source, ...)
 *
 * // Step 4: Later (e.g. upon NFC tap), generate response using preloaded key unlock data
 * val response = withContext(keyUnlockDataProvider) {
 *     mdocPresentmentGenerateResponse(
 *         selection = selection,
 *         deviceRequest = deviceRequest,
 *         eReaderKey = eReaderKey,
 *         sessionTranscript = sessionTranscript,
 *         source = source,
 *         faceMatchedCredentials = faceMatchedCredentials,
 *         ...
 *     )
 * }
 * ```
 *
 * @param deviceRequest The device request.
 * @param eReaderKey The ephemeral reader key, if available.
 * @param sessionTranscript the session transcript.
 * @param source the source of truth used for presentment.
 * @param keyAgreementPossible the list of curves for which key agreement is possible.
 * @param requesterAppId the appId if an app is making the request or `null`.
 * @param requesterOrigin the origin or `null`.
 * @param creationTime the time to use for `creationTime` when presenting credentials such as SD-JWT+KB VCs.
 * @param preselectedDocuments the list of documents the user may have preselected earlier (for
 *   example an OS-provided credential picker like Android's Credential Manager) or the empty list
 *   if the user didn't preselect.
 * @param onWaitingForUserInput called when waiting for input from the user (consent or authentication)
 * @param onDocumentsInFocus called with the documents currently selected for the user, including when
 *   first shown. If the user selects a different set of documents in the prompt, this will be called again.
 * @return a [Iso18013Response] containing [DeviceResponse] and [EventPresentmentData].
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws FaceNotMatchedException if face matching failed or was canceled.
 * @throws PresentmentCanceledException if the user canceled in a consent prompt.
 * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
 * @throws TransactionDataRendererNotAvailableException if [presentmentData] holds a transaction type
 *   with no renderer in [source]'s transaction data renderer repository.
 * @throws IllegalStateException if an error occurs while evaluating the request or generating
 *   the response.
 * @throws MdocTransportClosedException if the underlying transport is closed during presentment.
 * @throws Iso18013PresentmentTimeoutException if a presentment timeout occurs.
 */
@Throws(
    AuthenticationFailedException::class,
    CancellationException::class,
    FaceNotMatchedException::class,
    IllegalStateException::class,
    MdocTransportClosedException::class,
    Iso18013PresentmentTimeoutException::class,
    PresentmentCanceledException::class,
    PresentmentCannotSatisfyRequestException::class,
    TransactionDataRendererNotAvailableException::class
)
suspend fun mdocPresentment(
    deviceRequest: DeviceRequest,
    eReaderKey: EcPublicKey?,
    sessionTranscript: DataItem,
    source: PresentmentSource,
    keyAgreementPossible: List<EcCurve>,
    requesterAppId: String?,
    requesterOrigin: String?,
    creationTime: Instant = Clock.System.now(),
    preselectedDocuments: List<Document> = emptyList(),
    onWaitingForUserInput: () -> Unit = {},
    onDocumentsInFocus: (documents: List<Document>) -> Unit
): Iso18013Response {
    val effectiveKeyAgreementPossible = eReaderKey?.curve?.let { readerCurve ->
        keyAgreementPossible.filter { it == readerCurve }
    } ?: emptyList()
    val consentStartTime = Clock.System.now()
    val selection = mdocPresentmentObtainConsent(
        deviceRequest = deviceRequest,
        source = source,
        keyAgreementPossible = effectiveKeyAgreementPossible,
        requesterAppId = requesterAppId,
        requesterOrigin = requesterOrigin,
        preselectedDocuments = preselectedDocuments,
        onWaitingForUserInput = onWaitingForUserInput,
        onDocumentsInFocus = onDocumentsInFocus
    )
    val keyUnlockDataProvider = mdocPresentmentAuthenticateUser(selection)
    val faceMatchedCredentials = mdocPerformFaceMatching(
        selection = selection,
        source = source,
        onWaitingForUserInput = onWaitingForUserInput,
    )
    val durationUserConsentAndAuth = Clock.System.now() - consentStartTime
    val genStartTime = Clock.System.now()
    val response = withContext(keyUnlockDataProvider) {
        mdocPresentmentGenerateResponse(
            selection = selection,
            deviceRequest = deviceRequest,
            eReaderKey = eReaderKey,
            sessionTranscript = sessionTranscript,
            source = source,
            requesterAppId = requesterAppId,
            requesterOrigin = requesterOrigin,
            creationTime = creationTime,
            faceMatchedCredentials = faceMatchedCredentials,
        )
    }
    return response.copy(
        durationUserConsentAndAuth = durationUserConsentAndAuth,
        durationResponseGeneration = Clock.System.now() - genStartTime,
    )
}

internal suspend fun computeDeviceNamespaces(
    match: PresentmentCredentialMatch,
    faceMatchedCredentials: List<Credential>,
): DeviceNamespaces {
    val transactionResponse = computeTransactionResponse(match)
    val requested = isChv1Requested(match)
    val mso = (match.credential as? MdocCredential)?.mso
    val authorized = mso?.let {
        it.deviceKeyAuthorizedNamespaces.contains(ISO_23220_5_CHV_1_NAMESPACE) ||
            it.deviceKeyAuthorizedDataElements[ISO_23220_5_CHV_1_NAMESPACE]
                ?.contains(ISO_23220_5_CHV_1_DATA_ELEMENT) == true
    } == true

    val shouldIncludeChv1 = faceMatchedCredentials.contains(match.credential) && requested && authorized

    if (!shouldIncludeChv1) {
        return transactionResponse
    }

    val merged = mutableMapOf<String, MutableMap<String, DataItem>>()
    for ((namespace, elements) in transactionResponse.data) {
        merged.getOrPut(namespace) { mutableMapOf() }.putAll(elements)
    }
    merged.getOrPut(ISO_23220_5_CHV_1_NAMESPACE) { mutableMapOf() }[ISO_23220_5_CHV_1_DATA_ELEMENT] = Simple.TRUE

    return buildDeviceNamespaces {
        for ((namespace, elements) in merged) {
            addNamespace(namespace) {
                for ((elemName, elemValue) in elements) {
                    addDataElement(elemName, elemValue)
                }
            }
        }
    }
}

internal fun isChv1Requested(match: PresentmentCredentialMatch): Boolean = match.chv1Requested

internal fun isChv1Claim(reqClaim: RequestedClaim): Boolean {
    return reqClaim is MdocRequestedClaim &&
            reqClaim.namespaceName == ISO_23220_5_CHV_1_NAMESPACE &&
            reqClaim.dataElementName == ISO_23220_5_CHV_1_DATA_ELEMENT
}

internal suspend fun canSatisfyChv1(
    cred: Credential,
    presentmentSource: PresentmentSource,
    faceMatchingMode: FaceMatchingMode
): Boolean {
    if (cred !is KeyBoundMdocCredential) {
        return false
    }
    if (faceMatchingMode == FaceMatchingMode.NEVER) {
        return false
    }
    val authorized = cred.mso.deviceKeyAuthorizedNamespaces.contains(ISO_23220_5_CHV_1_NAMESPACE) ||
        cred.mso.deviceKeyAuthorizedDataElements[ISO_23220_5_CHV_1_NAMESPACE]
            ?.contains(ISO_23220_5_CHV_1_DATA_ELEMENT) == true
    if (!authorized) {
        return false
    }
    val docType = presentmentSource.documentTypeRepository.getDocumentTypeForMdoc(cred.docType)
        ?: cred.document.getDocumentType()
    val peData = cred.document.portraitEquivalenceData ?: docType?.mdocDocumentType?.supportsPortraitImageEquivalence ?: return false
    val hasPortrait = cred.issuerNamespaces.data[peData.namespace]?.containsKey(peData.dataElementName) == true
    if (!hasPortrait) {
        return false
    }
    if (presentmentSource.getFaceMatcher() == null) {
        return false
    }
    return true
}

internal suspend fun computeTransactionResponse(
    match: PresentmentCredentialMatch
): DeviceNamespaces {
    if (match.transactionData.isEmpty()) {
        return buildDeviceNamespaces {}
    }
    // Refuse to sign a transaction that requires explicit acceptance unless the wallet actually
    // collected it, and refuse more than one such transaction per type. This keeps presentment
    // fail-closed when no consent prompt was shown or no application renderer was registered for
    // the type.
    checkTransactionsPresentable(
        transactions = match.transactionData,
        transactionUserInput = match.transactionUserInput
    )
    val isIso18013 = match.source is PresentmentCredentialMatchSourceIso18013
    val docRequestId = (match.source as? PresentmentCredentialMatchSourceIso18013)?.docRequest?.docRequestId
    val groupedByNamespace = mutableMapOf<String, MutableMap<String, DataItem>>()

    if (isIso18013) {
        val typesWithResponseElements = mutableSetOf<String>()
        for (transaction in match.transactionData) {
            val responseMap = transaction.generateMdocResponseElements(
                credential = match.credential,
                userInput = match.transactionUserInput[transaction.type.identifier],
                docRequestId = docRequestId
            )
            val cborMap = buildCborMap {
                for ((key, value) in responseMap) {
                    put(key, value)
                }
            }
            val ns = ISO_18013_TRANSACTION_DATA_NAMESPACE
            val identifier = transaction.type.identifier
            val responses = groupedByNamespace.getOrPut(ns) { mutableMapOf() }
            if (responseMap.isNotEmpty()) {
                check(typesWithResponseElements.add(identifier)) {
                    "Duplicate transaction response for '$identifier'"
                }
                responses[identifier] = cborMap
            } else if (identifier !in responses) {
                responses[identifier] = cborMap
            }
        }
    } else {
        for (transaction in match.transactionData) {
            val responseMap = transaction.generateMdocResponseElements(
                credential = match.credential,
                userInput = match.transactionUserInput[transaction.type.identifier],
                docRequestId = null
            )
            val ns = transaction.type.getMdocResponseNamespace(TransactionProtocol.OPENID4VP)
            val nsMap = groupedByNamespace.getOrPut(ns) { mutableMapOf() }
            for ((key, value) in responseMap) {
                check(key !in nsMap) { "Duplicate transaction response element '$key' in '$ns'" }
                nsMap[key] = value
            }
        }
    }

    return buildDeviceNamespaces {
        for ((namespace, elements) in groupedByNamespace) {
            addNamespace(namespace) {
                for ((elemName, elemValue) in elements) {
                    addDataElement(elemName, elemValue)
                }
            }
        }
    }
}