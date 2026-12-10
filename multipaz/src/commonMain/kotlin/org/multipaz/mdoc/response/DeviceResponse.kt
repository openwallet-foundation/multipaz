package org.multipaz.mdoc.response

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Uint
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.devicesigned.DeviceNamespaces
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.response.DeviceResponse.Companion.STATUS_OK
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.presentment.TransactionData
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.verification.DelegationPolicy
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Top-level device response in ISO 18013-5.
 *
 * To construct an instance use [buildDeviceResponse].
 *
 * For a response received from a remote mdoc use [DeviceResponse.Companion.fromDataItem].
 * Note that you have to manually call [verify] before accessing the [documents] field
 * for instances created this way.
 *
 * @property version the version of the device response (`"1.0"` or `"1.1"`).
 * @property status the status field containing for example [STATUS_OK] or [STATUS_GENERAL_ERROR].
 * @property documents a list of returned and verified documents.
 * @property zkDocuments a list of returned documents with ZKP.
 * @property encryptedDocuments a list of returned encrypted documents.
 * @property otherDocuments a list of returned documents in other formats, such as SD-JWT VC.
 * @property documentErrors a list of returned errors.
 */
@ConsistentCopyVisibility
data class DeviceResponse internal constructor(
    val version: String,
    val status: Int,
    private val documents_: List<MdocDocument>,
    val zkDocuments: List<ZkDocument>,
    val encryptedDocuments: List<EncryptedDocuments>,
    val otherDocuments: List<OtherDocument>,
    val documentErrors: List<Map<String, Int>>
) {
    init {
        require(
            status == STATUS_OK || (
                documents_.isEmpty() &&
                    zkDocuments.isEmpty() &&
                    encryptedDocuments.isEmpty() &&
                    otherDocuments.isEmpty()
                )
        ) {
            "DeviceResponse with non-zero status ($status) must not contain any documents"
        }
        if (version.mdocVersionCompareTo("1.1") >= 0) {
            for (encDoc in encryptedDocuments) {
                encDoc.requireInnerDocRequestIds = true
            }
        }
    }

    private var numTimesVerifyCalled = 0

    val documents: List<MdocDocument>
        get() = if (numTimesVerifyCalled == 0) {
            throw IllegalStateException("verify() not yet called")
        } else {
            documents_
        }

    /**
     * Verifies the integrity of the returned documents, according to ISO/IEC 18013-5.
     *
     * The following checks are performed for each [MdocDocument] instance in [documents]:
     * - For [MdocDocument.issuerAuth] the signature is checked against the leaf certificate in the associated X.509 chain.
     * - The document type in the MSO matches the docType in the response.
     * - The MSO's signed date is within the validity period of the leaf certificate in the associated X.509 chain.
     * - If [rejectIfValidUntilAfterNotAfter] is true, the MSO's validUntil date does not exceed the leaf certificate's validity period.
     * - The MSO is validity period includes the passed-in [atTime].
     * - The data returned in [MdocDocument.issuerNamespaces] is checked against digests in the MSO.
     * - The device-authentication structures (ECDSA or MAC) are checked.
     * - If any data elements are returned as part of DeviceSigned, all those data elements or
     *   their namespace are included in the keyAuthorizations map in the DeviceKeyInfo map in the MSO.
     * - For each transaction data in the list, verifies that transaction hash is present in the
     *    response and matches the hash of the source transaction data
     *
     * The following checks are performed for each [OtherDocument] instance in [otherDocuments]:
     *  - For document format `dc+sd-jwt`:
     *    - The SD-JWT or SD-JWT+KB is constructed from decompressing [OtherDocument.data]
     *    - Validates the issuer JWT `typ` header (`dc+sd-jwt`, `vc+sd-jwt`, `application/dc+sd-jwt`,
     *      or `application/vc+sd-jwt`), validates the `x5c` certificate chain at [atTime], and
     *      ensures that if the leaf certificate specifies `keyUsage` it includes `DIGITAL_SIGNATURE`.
     *    - Verification is done with [org.multipaz.sdjwt.SdJwtKb.verify] (or `SdJwt.verify` for keyless
     *      credentials when permitted) using the issuer signing key from the leaf certificate in
     *      [org.multipaz.sdjwt.SdJwt.x5c], both `nonce` and `aud` derived from
     *      `base64url(SHA-256(SessionTranscriptBytes))` per ISO/IEC 18013-5 Second Edition
     *      Annex H.2, creation-time checked against [atTime], and transaction data hashes and
     *      requested `hashAlgorithms` allowlists enforced.
     *    - The credential's validity period (`nbf`/`exp`) includes the passed-in [atTime].
     *
     * The following checks are expected to be done by the application:
     * - Determining whether the issuer's document signing certificate is trusted.
     *   An application can use [org.multipaz.trustmanagement.TrustManagerInterface] to do this.
     * - Checking profile-specific issuer policies (such as SD-JWT VC `iss` vs. leaf certificate SAN
     *   or `vct` policy checks) if required by the deployment profile.
     * - Checking whether any X.509 certificates in the issuer chain are revoked (e.g. via CRL or OCSP)
     *   and whether the MSO/credential itself is revoked (e.g. via [org.multipaz.revocation.RevocationChecker]
     *   against [org.multipaz.mdoc.mso.MobileSecurityObject.revocationStatus]). Neither check is
     *   performed automatically by this method.
     * - Checking the integrity of any Zero-Knowledge Proofs for documents returned in [zkDocuments].
     *   An application can use [org.multipaz.mdoc.zkp.ZkSystem] to do this.
     * - Checking or decrypting any encrypted documents returned in [encryptedDocuments].
     *   Use [EncryptedDocuments.decrypt] to do this.
     *
     * @param sessionTranscript the session transcript to use.
     * @param eReaderKey the ephemeral reader key or `null` if not using session encryption.
     * @param deviceRequest the request to which this response is given; required when matching
     *   returned documents against request constraints or when transaction data was sent in the request.
     * @param documentTypeRepository repository that contains all known transaction types; must
     *   be given if [deviceRequest] is given and contains transaction data.
     * @param atTime the point in time for validating whether returned documents are valid.
     * @param rejectIfValidUntilAfterNotAfter if true, rejects the MSO if its `validUntil` date exceeds
     *   the Document Signer certificate validity period according to ISO/IEC 18013-5 Second Edition
     *   clause 11.8.1. This defaults to `false` as this check is discretionary for readers ("may reject")
     *   and official test vectors in ISO/IEC 18013-5:2021 Annex D have `validUntil` after `notAfter`.
     * @param maxOtherDocumentDecompressedSize maximum allowed decompressed size in bytes for each
     *   [OtherDocument] payload. Defaults to [OtherDocument.DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @param maxTotalOtherDocumentsDecompressedSize maximum total decompressed size in bytes across
     *   all [OtherDocument] payloads in this response. Defaults to at least
     *   [DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE].
     * @param delegation whether an SD-JWT VC in an [OtherDocument] may be a Delegated SD-JWT
     *   (`draft-ietf-oauth-delegate-sd-jwt`), and what kinds of one are accepted; `null` (the
     *   default) refuses delegation. A non-`null` policy applies to every `dc+sd-jwt`
     *   [OtherDocument] in the response, not only ones answering a delegating type — check
     *   [org.multipaz.verification.JsonVerifiedPresentation.delegation] on each returned
     *   presentation if delegation is expected only for some of them.
     * @throws IllegalArgumentException if a decompression size limit is negative or if an
     *   [OtherDocument] payload fails decompression or exceeds the allowed size.
     * @throws IllegalStateException if validation fails.
     */
    suspend fun verify(
        sessionTranscript: DataItem,
        eReaderKey: AsymmetricKey? = null,
        deviceRequest: DeviceRequest? = null,
        documentTypeRepository: DocumentTypeRepository? = null,
        atTime: Instant = Clock.System.now(),
        rejectIfValidUntilAfterNotAfter: Boolean = false,
        maxOtherDocumentDecompressedSize: Int = OtherDocument.DEFAULT_MAX_DECOMPRESSED_SIZE,
        maxTotalOtherDocumentsDecompressedSize: Int = maxOf(
            DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE,
            maxOtherDocumentDecompressedSize
        ),
        delegation: DelegationPolicy? = null,
    ) {
        require(maxOtherDocumentDecompressedSize >= 0) {
            "maxOtherDocumentDecompressedSize must be non-negative, was $maxOtherDocumentDecompressedSize"
        }
        require(maxTotalOtherDocumentsDecompressedSize >= 0) {
            "maxTotalOtherDocumentsDecompressedSize must be non-negative, was $maxTotalOtherDocumentsDecompressedSize"
        }
        numTimesVerifyCalled += 1
        val requireDocRequestIds = version.mdocVersionCompareTo("1.1") >= 0
        if (requireDocRequestIds) {
            documents_.forEachIndexed { index, doc ->
                if (doc.docRequestIds == null) {
                    throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in Document at index $index for DeviceResponse version '$version'"
                    )
                }
            }
            zkDocuments.forEachIndexed { index, zkDoc ->
                if (zkDoc.docRequestIds == null) {
                    throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in ZkDocument at index $index for DeviceResponse version '$version'"
                    )
                }
            }
            otherDocuments.forEachIndexed { index, otherDoc ->
                if (otherDoc.docRequestIds == null) {
                    throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in OtherDocument at index $index for DeviceResponse version '$version'"
                    )
                }
            }
        }
        encryptedDocuments.forEach { encDoc ->
            if (encDoc.docRequestIds.distinct().size != encDoc.docRequestIds.size) {
                throw IllegalStateException("Duplicate docRequestIds ${encDoc.docRequestIds} in EncryptedDocuments")
            }
        }
        if (deviceRequest != null &&
            deviceRequest.docRequests.any { it.hasTransactionData() } &&
            documentTypeRepository == null
        ) {
            throw IllegalStateException(
                "documentTypeRepository is required when DeviceRequest contains transaction data"
            )
        }
        documents_.forEach { document ->
            val keyBindingRequired: Boolean
            val transactionData = if (deviceRequest == null) {
                keyBindingRequired = true
                emptyList()
            } else {
                val explicitIds = document.docRequestIds
                if (explicitIds != null) {
                    if (explicitIds.distinct().size != explicitIds.size) {
                        throw IllegalStateException("Duplicate docRequestIds $explicitIds in MdocDocument")
                    }
                    for (id in explicitIds) {
                        val req = deviceRequest.docRequests.getOrNull(id)
                            ?: throw IllegalStateException("Invalid docRequestId $id in MdocDocument")
                        validateMdocAgainstDocRequest(document, id, req, deviceRequest)
                    }
                    keyBindingRequired = explicitIds.isEmpty() ||
                        explicitIds.any { !deviceRequest.docRequests[it].allowsKeyless(deviceRequest) }
                    if (documentTypeRepository == null) {
                        emptyList()
                    } else {
                        validateSignedMdocTransactionDocRequestIds(
                            document = document,
                            allowedIds = explicitIds,
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                        resolveEncryptedMdocTransactions(
                            document = document,
                            reqIds = explicitIds,
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                    }
                } else {
                    val docRequestId = findDocRequestId(deviceRequest, documentTypeRepository, document)
                    if (docRequestId < 0) {
                        throw IllegalStateException(
                            "Cannot resolve DocRequest for document with docType '${document.docType}'"
                        )
                    }
                    if (!matchesMdocIssuerIdentifiers(document, deviceRequest.docRequests[docRequestId])) {
                        throw IllegalStateException(
                            "Document certificate chain does not match requested issuerIdentifiers for docType '${document.docType}'"
                        )
                    }
                    keyBindingRequired = !deviceRequest.docRequests[docRequestId].allowsKeyless(deviceRequest)
                    if (documentTypeRepository == null) {
                        emptyList()
                    } else {
                        resolveEncryptedMdocTransactions(
                            document = document,
                            reqIds = listOf(docRequestId),
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                    }
                }
            }
            document.verify(
                sessionTranscript = sessionTranscript,
                eReaderKey = eReaderKey,
                transactionData = transactionData,
                atTime = atTime,
                rejectIfValidUntilAfterNotAfter = rejectIfValidUntilAfterNotAfter,
                keyBindingRequired = keyBindingRequired,
            )
        }
        if (deviceRequest != null) {
            zkDocuments.forEach { zkDocument ->
                val explicitIds = zkDocument.docRequestIds
                if (explicitIds != null) {
                    if (explicitIds.distinct().size != explicitIds.size) {
                        throw IllegalStateException("Duplicate docRequestIds $explicitIds in ZkDocument")
                    }
                    for (id in explicitIds) {
                        val req = deviceRequest.docRequests.getOrNull(id)
                            ?: throw IllegalStateException("Invalid docRequestId $id in ZkDocument")
                        validateZkDocAgainstDocRequest(zkDocument, id, req)
                    }
                } else {
                    val matchingZkRequests = deviceRequest.docRequests.filter { req ->
                        req.docType == zkDocument.documentData.docType &&
                            (req.docRequestInfo?.docFormat ?: "mso_mdoc") in listOf("mso_mdoc", "mso_mdoc_zk") &&
                            req.docRequestInfo?.zkRequest != null &&
                            req.docRequestInfo.zkRequest.systemSpecs.any { it.id == zkDocument.documentData.zkSystemSpecId }
                    }
                    if (matchingZkRequests.isEmpty()) {
                        throw IllegalStateException(
                            "Cannot resolve DocRequest with matching zkRequest for ZkDocument with docType '${zkDocument.documentData.docType}'"
                        )
                    }
                    if (matchingZkRequests.all {
                            it.hasTransactionData() && it.docRequestInfo?.alternativeDataElements.isNullOrEmpty()
                        }
                    ) {
                        throw IllegalStateException("Transaction data is not supported with ZkDocument")
                    }
                    val issuerMatchingZkRequests = matchingZkRequests.filter { req ->
                        matchesZkIssuerIdentifiers(zkDocument, req)
                    }
                    if (issuerMatchingZkRequests.isEmpty()) {
                        throw IllegalStateException(
                            "ZkDocument certificate chain does not match requested issuerIdentifiers for docType '${zkDocument.documentData.docType}'"
                        )
                    }
                }
            }
            encryptedDocuments.forEach { encDoc ->
                for (reqId in encDoc.docRequestIds) {
                    val req = deviceRequest.docRequests.getOrNull(reqId)
                        ?: throw IllegalStateException("Invalid docRequestId $reqId for EncryptedDocuments")
                    if (req.docRequestInfo?.docResponseEncryption == null) {
                        throw IllegalStateException(
                            "Unexpected EncryptedDocuments for DocRequest $reqId without docResponseEncryption"
                        )
                    }
                }
            }
        }
        var remainingOtherDocDecompressedBytes = maxTotalOtherDocumentsDecompressedSize
        otherDocuments.forEach { otherDocument ->
            otherDocument.clearVerificationState()
            val explicitIds = otherDocument.docRequestIds
            if (deviceRequest != null && explicitIds != null) {
                if (explicitIds.distinct().size != explicitIds.size) {
                    throw IllegalStateException("Duplicate docRequestIds $explicitIds in OtherDocument")
                }
                for (id in explicitIds) {
                    if (id !in deviceRequest.docRequests.indices) {
                        throw IllegalStateException("Invalid docRequestId $id in OtherDocument")
                    }
                }
                val transactionData: List<TransactionData<*>>
                val keyBindingRequired = explicitIds.isEmpty() ||
                    explicitIds.any { !deviceRequest.docRequests[it].allowsKeyless(deviceRequest) }
                val parsedSdJwt = if (otherDocument.docFormat == "dc+sd-jwt") {
                    val limit = minOf(maxOtherDocumentDecompressedSize, remainingOtherDocDecompressedBytes)
                    val parsed = otherDocument.parseSdJwtPresentation(maxDecompressedSize = limit)
                    remainingOtherDocDecompressedBytes -= parsed.decompressedSize
                    val sdJwt = parsed.sdJwt
                    val vct = (sdJwt.jwtBody["vct"] as? JsonPrimitive)?.content
                        ?: throw IllegalStateException("OtherDocument is missing 'vct' claim")
                    for (id in explicitIds) {
                        validateSdJwtAgainstDocRequest(
                            sdJwt = sdJwt,
                            isKeyless = !parsed.keyBound,
                            vct = vct,
                            reqId = id,
                            docRequest = deviceRequest.docRequests[id],
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                    }
                    transactionData = if (documentTypeRepository == null) {
                        emptyList()
                    } else {
                        parsed.signedBody?.let { signedBody ->
                            validateSignedSdJwtTransactionDocRequestIds(
                                signedBody = signedBody,
                                allowedIds = explicitIds,
                                deviceRequest = deviceRequest,
                                documentTypeRepository = documentTypeRepository
                            )
                        }
                        resolveEncryptedSdJwtTransactions(
                            signedBody = parsed.signedBody,
                            reqIds = explicitIds,
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                    }
                    parsed
                } else {
                    transactionData = emptyList()
                    null
                }
                otherDocument.verify(
                    sessionTranscript = sessionTranscript,
                    eReaderKey = eReaderKey,
                    transactionData = transactionData,
                    atTime = atTime,
                    keyBindingRequired = keyBindingRequired,
                    maxDecompressedSize = maxOtherDocumentDecompressedSize,
                    parsedSdJwt = parsedSdJwt,
                    delegation = delegation,
                )
            } else {
                val parsedSdJwt = if (otherDocument.docFormat == "dc+sd-jwt") {
                    val limit = minOf(maxOtherDocumentDecompressedSize, remainingOtherDocDecompressedBytes)
                    otherDocument.parseSdJwtPresentation(maxDecompressedSize = limit).also {
                        remainingOtherDocDecompressedBytes -= it.decompressedSize
                    }
                } else {
                    null
                }
                val docRequestId = if (deviceRequest == null) {
                    -1
                } else {
                    findDocRequestId(deviceRequest, documentTypeRepository, otherDocument, parsedSdJwt)
                }
                val docRequest = if (deviceRequest != null && docRequestId in deviceRequest.docRequests.indices) {
                    deviceRequest.docRequests[docRequestId]
                } else {
                    null
                }
                if (deviceRequest != null && docRequest == null) {
                    throw IllegalStateException("Cannot resolve DocRequest for otherDocument")
                }
                val keyBindingRequired = deviceRequest == null ||
                    docRequest == null ||
                    !docRequest.allowsKeyless(deviceRequest)
                val transactionData = if (deviceRequest == null || docRequest == null || documentTypeRepository == null) {
                    emptyList()
                } else {
                    resolveEncryptedSdJwtTransactions(
                        signedBody = parsedSdJwt?.signedBody,
                        reqIds = listOf(docRequestId),
                        deviceRequest = deviceRequest,
                        documentTypeRepository = documentTypeRepository
                    )
                }
                otherDocument.verify(
                    sessionTranscript = sessionTranscript,
                    eReaderKey = eReaderKey,
                    transactionData = transactionData,
                    atTime = atTime,
                    keyBindingRequired = keyBindingRequired,
                    maxDecompressedSize = maxOtherDocumentDecompressedSize,
                    parsedSdJwt = parsedSdJwt,
                    delegation = delegation,
                )
                if (docRequest != null && parsedSdJwt != null) {
                    if (!matchesSdJwtIssuerIdentifiers(parsedSdJwt.sdJwt, docRequest)) {
                        throw IllegalStateException(
                            "OtherDocument certificate chain does not match requested issuerIdentifiers"
                        )
                    }
                }
            }
        }
    }

    /**
     * Validates that a single-document response complies with the negotiated [mdocFormat] before
     * cryptographic verification runs.
     *
     * @param mdocFormat the negotiated OpenID4VP `mso_mdoc` / `mso_mdoc_zk` format constraints.
     * @throws IllegalStateException if the response is not single-document or violates
     *   `issuerauth_alg_values` / `deviceauth_alg_values`.
     */
    internal fun checkSingleDocVpFormat(
        mdocFormat: OpenID4VPVpFormatsSupported.MsoMdocFormat,
    ) {
        if (otherDocuments.isNotEmpty() || encryptedDocuments.isNotEmpty()) {
            throw IllegalStateException("Not a single-document DeviceResponse")
        }
        val hasSingleDoc = documents_.size == 1 && zkDocuments.isEmpty()
        val hasSingleZkDoc = zkDocuments.size == 1 && documents_.isEmpty()
        if (!hasSingleDoc && !hasSingleZkDoc) {
            throw IllegalStateException("Not a single-document DeviceResponse")
        }
        for (doc in documents_) {
            if (mdocFormat.issuerAuthAlgValues != null) {
                val algItem = doc.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]
                    as? CborInt
                    ?: throw IllegalStateException("Missing or invalid COSE 'alg' header in mdoc IssuerAuth")
                val algLong = algItem.asNumber
                if (algLong !in Int.MIN_VALUE..Int.MAX_VALUE) {
                    throw IllegalStateException("Out-of-range COSE 'alg' $algLong in mdoc IssuerAuth")
                }
                val x5cItem = doc.issuerAuth.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                    ?: doc.issuerAuth.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                    ?: throw IllegalStateException("Missing x5chain in mdoc IssuerAuth")
                val issuerLeafKey = try {
                    x5cItem.asX509CertChain.certificates.firstOrNull()?.publicKey
                } catch (e: IllegalArgumentException) {
                    throw IllegalStateException("Invalid x5chain in mdoc IssuerAuth", e)
                } ?: throw IllegalStateException("Empty x5chain in mdoc IssuerAuth")
                if (!OpenID4VPVpFormatsSupported.matchesCoseAlgorithm(
                        wireAlgId = algLong.toInt(),
                        publicKey = issuerLeafKey,
                        allowedAlgIds = mdocFormat.issuerAuthAlgValues,
                    )
                ) {
                    throw IllegalStateException(
                        "mdoc IssuerAuth algorithm ${algLong.toInt()} is not in allowed " +
                            "issuerauth_alg_values ${mdocFormat.issuerAuthAlgValues}"
                    )
                }
            }
            if (mdocFormat.deviceAuthAlgValues != null) {
                when (val auth = doc.deviceAuth) {
                    is DeviceAuth.Signature -> {
                        val algItem = auth.signature.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]
                            as? CborInt
                            ?: throw IllegalStateException(
                                "Missing or invalid COSE 'alg' header in mdoc DeviceSignature"
                            )
                        val algLong = algItem.asNumber
                        if (algLong !in Int.MIN_VALUE..Int.MAX_VALUE) {
                            throw IllegalStateException(
                                "Out-of-range COSE 'alg' $algLong in mdoc DeviceSignature"
                            )
                        }
                        if (doc.issuerAuth.payload == null) {
                            throw IllegalStateException("Missing payload in mdoc IssuerAuth")
                        }
                        val deviceKey = try {
                            doc.mso.deviceKey
                        } catch (e: IllegalArgumentException) {
                            throw IllegalStateException("Invalid MSO in mdoc IssuerAuth", e)
                        }
                        if (!OpenID4VPVpFormatsSupported.matchesCoseAlgorithm(
                                wireAlgId = algLong.toInt(),
                                publicKey = deviceKey,
                                allowedAlgIds = mdocFormat.deviceAuthAlgValues,
                            )
                        ) {
                            throw IllegalStateException(
                                "mdoc DeviceSignature algorithm ${algLong.toInt()} is not in allowed " +
                                    "deviceauth_alg_values ${mdocFormat.deviceAuthAlgValues}"
                            )
                        }
                    }
                    is DeviceAuth.Mac -> throw IllegalStateException(
                        "mdoc DeviceAuth.Mac is not allowed by OpenID4VP deviceauth_alg_values " +
                            "${mdocFormat.deviceAuthAlgValues}"
                    )
                    null -> {}
                }
            }
        }
        for (zkDoc in zkDocuments) {
            if (mdocFormat.issuerAuthAlgValues != null) {
                val issuerLeafKey = zkDoc.documentData.msoX5chain?.certificates?.firstOrNull()?.publicKey
                    ?: throw IllegalStateException(
                        "Missing issuer certificate chain in ZkDocument for issuerauth_alg_values enforcement"
                    )
                if (!OpenID4VPVpFormatsSupported.isPublicKeyCompatibleWithCoseAlgorithms(
                        publicKey = issuerLeafKey,
                        allowedAlgIds = mdocFormat.issuerAuthAlgValues,
                    )
                ) {
                    throw IllegalStateException(
                        "ZkDocument issuer certificate key is incompatible with allowed issuerauth_alg_values " +
                            "${mdocFormat.issuerAuthAlgValues}"
                    )
                }
            }
            if (mdocFormat.deviceAuthAlgValues != null) {
                throw IllegalStateException(
                    "Cannot enforce deviceauth_alg_values on 'mso_mdoc_zk' presentation because ZkDocument does " +
                        "not expose device authentication algorithm metadata"
                )
            }
        }
    }

    /**
     * Similar to [verify] but for simple responses containing only a single document.
     *
     * [DeviceResponse] must contain a single document. Parsed transaction data is supplied
     * using [transactionData] parameter instead of [DeviceRequest].
     *
     * @param sessionTranscript the session transcript to use.
     * @param transactionData transaction data that was associated with the request
     * @param atTime the point in time for validating whether returned documents are valid.
     * @param rejectIfValidUntilAfterNotAfter if true, rejects the MSO if its `validUntil` date exceeds
     *   the Document Signer certificate validity period according to ISO/IEC 18013-5 Second Edition
     *   clause 11.8.1. This defaults to `false` as this check is discretionary for readers ("may reject")
     *   and official test vectors in ISO/IEC 18013-5:2021 Annex D have `validUntil` after `notAfter`.
     * @param keyBindingRequired if true (the default), rejects non-key-bound documents that omit `deviceSigned`.
     * @throws IllegalStateException if validation fails.
     */
    suspend fun verifySingleDoc(
        sessionTranscript: DataItem,
        transactionData: List<TransactionData<*>>,
        atTime: Instant = Clock.System.now(),
        rejectIfValidUntilAfterNotAfter: Boolean = false,
        keyBindingRequired: Boolean = true,
    ) {
        if (otherDocuments.isNotEmpty() || encryptedDocuments.isNotEmpty()) {
            throw IllegalStateException("Not a single-document DeviceResponse")
        }
        val requireDocRequestIds = version.mdocVersionCompareTo("1.1") >= 0
        if (documents_.size == 1 && zkDocuments.isEmpty()) {
            val doc = documents_.first()
            if (requireDocRequestIds && doc.docRequestIds == null) {
                throw IllegalStateException(
                    "Missing mandatory 'docRequestIds' in Document for DeviceResponse version '$version'"
                )
            }
            numTimesVerifyCalled += 1
            doc.verify(
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                transactionData = transactionData,
                atTime = atTime,
                rejectIfValidUntilAfterNotAfter = rejectIfValidUntilAfterNotAfter,
                keyBindingRequired = keyBindingRequired,
            )
        } else if (zkDocuments.size == 1 && documents_.isEmpty()) {
            val zkDoc = zkDocuments.first()
            if (requireDocRequestIds && zkDoc.docRequestIds == null) {
                throw IllegalStateException(
                    "Missing mandatory 'docRequestIds' in ZkDocument for DeviceResponse version '$version'"
                )
            }
            if (transactionData.isNotEmpty()) {
                throw IllegalStateException("Transaction data is not supported with ZkDocument")
            }
            numTimesVerifyCalled += 1
            // Zero-knowledge proof is verified when generating response
        } else {
            throw IllegalStateException("Not a single-document DeviceResponse")
        }
    }

    /**
     * Generates CBOR compliant with the CDDL for `DeviceResponse` according to ISO 18013-5.
     *
     * @return a [DataItem].
     */
    fun toDataItem() = buildCborMap {
        put("version", version)
        put("status", status)
        if (documents_.isNotEmpty()) {
            putCborArray("documents") {
                documents_.forEach { add(it.toDataItem()) }
            }
        }
        if (zkDocuments.isNotEmpty()) {
            putCborArray("zkDocuments") {
                zkDocuments.forEach { add(it.toDataItem()) }
            }
        }
        if (encryptedDocuments.isNotEmpty()) {
            putCborArray("encryptedDocuments") {
                encryptedDocuments.forEach { add(it.toDataItem()) }
            }
        }
        if (otherDocuments.isNotEmpty()) {
            putCborArray("otherDocuments") {
                otherDocuments.forEach { add(it.toDataItem()) }
            }
        }
        if (documentErrors.isNotEmpty()) {
            putCborArray("documentErrors") {
                documentErrors.forEach {
                    addCborMap {
                        it.entries.forEach { (docType, errorCode) ->
                            put(docType, errorCode)
                        }
                    }
                }
            }
        }
    }

    private fun findDocRequestId(
        deviceRequest: DeviceRequest,
        documentTypeRepository: DocumentTypeRepository?,
        doc: MdocDocument
    ): Int {
        if (documentTypeRepository != null) {
            var docRequestId: ULong? = null
            val presentTransactionIds = mutableListOf<String>()
            val data = doc.deviceNamespaces.data
            for (transactionType in documentTypeRepository.transactionTypes) {
                val transactionItem =
                    data[ISO_18013_TRANSACTION_DATA_NAMESPACE]?.get(transactionType.identifier) ?: continue
                presentTransactionIds.add(transactionType.identifier)
                val transactionDocRequestId = transactionItem.getOrNull("docRequestId") as? Uint
                    ?: throw IllegalStateException(
                        "'docRequestId' is missing or invalid for transaction '${transactionType.identifier}'"
                    )
                if (docRequestId == null) {
                    docRequestId = transactionDocRequestId.value
                } else if (docRequestId != transactionDocRequestId.value) {
                    throw IllegalStateException("inconsistent 'docRequestId' values")
                }
            }
            if (docRequestId != null) {
                val id = docRequestId.toInt()
                if (docRequestId != id.toULong() || id !in deviceRequest.docRequests.indices) {
                    throw IllegalStateException("Invalid 'docRequestId' value $docRequestId")
                }
                val req = deviceRequest.docRequests[id]
                if ((req.docRequestInfo?.docFormat ?: "mso_mdoc") != "mso_mdoc" || req.docType != doc.docType) {
                    throw IllegalStateException(
                        "DocRequest at index $id does not match document with docType '${doc.docType}'"
                    )
                }
                val requestedTxIds = req.getTransactionData(documentTypeRepository).map { it.type.identifier }.toSet()
                for (txId in presentTransactionIds) {
                    if (txId !in requestedTxIds) {
                        throw IllegalStateException("Transaction '$txId' was not requested in DocRequest $id")
                    }
                }
                return id
            }
        }
        val matchingIndices = deviceRequest.docRequests.indices.filter { index ->
            val req = deviceRequest.docRequests[index]
            req.docType == doc.docType &&
                (req.docRequestInfo?.docFormat ?: "mso_mdoc") == "mso_mdoc" &&
                (doc.deviceAuth != null || req.allowsKeyless(deviceRequest))
        }
        if (matchingIndices.size == 1) {
            return matchingIndices.single()
        }
        if (matchingIndices.isNotEmpty() && matchingIndices.none { deviceRequest.docRequests[it].hasTransactionData() }) {
            return matchingIndices.first()
        }
        return -1
    }

    private suspend fun findDocRequestId(
        deviceRequest: DeviceRequest,
        documentTypeRepository: DocumentTypeRepository?,
        doc: OtherDocument,
        parsedSdJwt: ParsedSdJwtPresentation? = null,
    ): Int {
        if (doc.docFormat != "dc+sd-jwt") {
            return -1
        }
        val parsed = parsedSdJwt ?: doc.parseSdJwtPresentation()
        val sdJwt = parsed.sdJwt
        val signedBody = parsed.signedBody
        val vct = (sdJwt.jwtBody["vct"] as? JsonPrimitive)?.content ?: return -1
        if (documentTypeRepository != null && signedBody != null) {
            var docRequestId: Int? = null
            val presentTransactionIds = mutableListOf<String>()
            val sdJwtBody = signedBody
            for (transactionType in documentTypeRepository.transactionTypes) {
                val transactionResponse = sdJwtBody[transactionType.kbJwtResponseClaimName] ?: continue
                presentTransactionIds.add(transactionType.identifier)
                val transactionDocRequestId =
                    ((transactionResponse as? JsonObject)?.get("doc_request_id") as? JsonPrimitive)?.intOrNull
                        ?: throw IllegalStateException(
                            "'doc_request_id' is missing or invalid for transaction '${transactionType.identifier}'"
                        )
                if (docRequestId == null) {
                    docRequestId = transactionDocRequestId
                } else if (docRequestId != transactionDocRequestId) {
                    throw IllegalStateException("inconsistent 'doc_request_id' values")
                }
            }
            if (docRequestId != null) {
                if (docRequestId !in deviceRequest.docRequests.indices) {
                    throw IllegalStateException("Invalid 'doc_request_id' value $docRequestId")
                }
                val req = deviceRequest.docRequests[docRequestId]
                if (req.docRequestInfo?.docFormat != "dc+sd-jwt") {
                    throw IllegalStateException("DocRequest at index $docRequestId is not a dc+sd-jwt request")
                }
                val requestedTxIds = req.getTransactionData(documentTypeRepository).map { it.type.identifier }.toSet()
                for (txId in presentTransactionIds) {
                    if (txId !in requestedTxIds) {
                        throw IllegalStateException(
                            "Transaction '$txId' was not requested in DocRequest $docRequestId"
                        )
                    }
                }
                val isAllowedAlias = documentTypeRepository.vctMatches(vct, req.docType) &&
                    deviceRequest.docRequests.none {
                        it.docRequestInfo?.docFormat == "dc+sd-jwt" && it.docType == vct
                    }
                if (vct != req.docType && !isAllowedAlias) {
                    throw IllegalStateException(
                        "OtherDocument vct '$vct' does not match DocRequest at index $docRequestId"
                    )
                }
                return docRequestId
            }
        }
        val sdJwtIndices = deviceRequest.docRequests.indices.filter { index ->
            val req = deviceRequest.docRequests[index]
            req.docRequestInfo?.docFormat == "dc+sd-jwt" &&
                (parsed.keyBound || req.allowsKeyless(deviceRequest))
        }
        if (sdJwtIndices.isEmpty()) {
            return -1
        }
        val exactMatchingIndices = sdJwtIndices.filter { index ->
            deviceRequest.docRequests[index].docType == vct
        }
        val candidates = exactMatchingIndices.ifEmpty {
            if (documentTypeRepository == null) {
                emptyList()
            } else {
                sdJwtIndices.filter { index ->
                    documentTypeRepository.vctMatches(vct, deviceRequest.docRequests[index].docType)
                }
            }
        }
        if (candidates.isEmpty()) {
            return -1
        }
        if (candidates.size == 1) {
            return candidates.single()
        }
        if (candidates.none { deviceRequest.docRequests[it].hasTransactionData() }) {
            return candidates.first()
        }
        return -1
    }

    companion object {
        private const val TAG = "DeviceResponse"

        /**
         * Default maximum total decompressed size in bytes across all [OtherDocument] entries
         * in a [DeviceResponse] (4 MiB).
         */
        const val DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE: Int = 4 * 1024 * 1024

        /**
         * The status code for when documents are returned.
         *
         * This constant is intended to be used for the [status] property and the status parameter
         * in [buildDeviceResponse].
         *
         * This constant is defined in ISO/IEC 18013-5:2021 table 8.
         */
        const val STATUS_OK = 0

        /**
         * The status code for when the mdoc returns an error without any given reason.
         *
         * This constant is intended to be used for the [status] property and the status parameter
         * in [buildDeviceResponse].
         *
         * This constant is defined in ISO/IEC 18013-5:2021 table 8.
         */
        const val STATUS_GENERAL_ERROR = 10

        /**
         * The status code for when the mdoc indicates an error during CBOR decoding
         * that the data received is not valid CBOR.
         *
         * This constant is intended to be used for the [status] property and the status parameter
         * in [buildDeviceResponse].
         *
         * This constant is defined in ISO/IEC 18013-5:2021 table 8.
         */
        const val STATUS_CBOR_DECODING_ERROR = 11

        /**
         * The status code for when the mdoc indicates an error during CBOR validation, e.g. wrong CBOR structures.
         *
         * This constant is intended to be used for the [status] property and the status parameter
         * in [buildDeviceResponse].
         *
         * This constant is defined in ISO/IEC 18013-5:2021 table 8.
         */
        const val STATUS_CBOR_VALIDATION_ERROR = 12

        /**
         * An error code for data not returned.
         *
         * This constant is intended to be used in the errors parameter of the [Builder.addDocument]
         * and [EncryptedDocuments.Builder.addDocument] methods.
         *
         * This constant is defined in ISO/IEC 18013-5:2021 table 9.
         */
        const val ERROR_CODE_DATA_NOT_RETURNED = 0

        /**
         * Parses CBOR compliant with the CDDL for `DeviceResponse` according to ISO 18013-5.
         *
         * Note that you have to manually call [verify] before accessing the [documents] field
         * for instances created this way.
         *
         * @param dataItem a [DataItem] containing CBOR for `DeviceResponse`.
         * @return a [DeviceResponse].
         */
        suspend fun fromDataItem(dataItem: DataItem): DeviceResponse {
            val version = dataItem["version"].asTstr
            val status = dataItem["status"].asNumber.toInt()
            val documents = dataItem.getOrNull("documents")?.asArray?.map {
                MdocDocument.fromDataItem(it)
            }
            val zkDocuments = dataItem.getOrNull("zkDocuments")?.asArray?.map {
                ZkDocument.fromDataItem(it)
            }
            val encryptedDocuments = dataItem.getOrNull("encryptedDocuments")?.asArray?.map {
                EncryptedDocuments.fromDataItem(it)
            }
            val otherDocuments = dataItem.getOrNull("otherDocuments")?.asArray?.map {
                OtherDocument.fromDataItem(it)
            }
            val documentErrors = dataItem.getOrNull("documentErrors")?.asArray?.map {
                it.asMap.entries.associate { (docType, errorCode) ->
                    docType.asTstr to errorCode.asNumber.toInt()
                }
            }
            return DeviceResponse(
                version = version,
                status = status,
                documents_ = documents ?: emptyList(),
                zkDocuments = zkDocuments ?: emptyList(),
                encryptedDocuments = encryptedDocuments ?: emptyList(),
                otherDocuments = otherDocuments ?: emptyList(),
                documentErrors = documentErrors ?: emptyList()
            )
        }
    }

    /**
     * A builder for [DeviceResponse].
     *
     * @param sessionTranscript the session transcript to use.
     * @param status the status to use in the response, for example [STATUS_OK].
     * @param eReaderKey the ephemeral reader key or `null` if not using session encryption.
     * @param version the version to use or `null` to automatically select the version.
     */
    class Builder(
        internal val sessionTranscript: DataItem,
        private val status: Int,
        private val eReaderKey: EcPublicKey? = null,
        private val version: String? = null,
    ) {
        internal val documents = mutableListOf<MdocDocument>()
        internal val zkDocuments = mutableListOf<ZkDocument>()
        internal val encryptedDocuments = mutableListOf<EncryptedDocuments>()
        internal val otherDocuments = mutableListOf<OtherDocument>()
        internal val documentErrors = mutableListOf<Map<String, Int>>()

        /**
         * Low-level function to add a [MdocDocument] to the response.
         *
         * @param document the [MdocDocument] to add to the response.
         * @return the builder.
         */
        fun addDocument(document: MdocDocument) = apply {
            documents.add(document)
        }

        /**
         * Low-level function to add a [MdocDocument] to the response.
         *
         * @param docType the type of the document, e.g. "org.iso.18013.5.1.mDL".
         * @param issuerAuth the issuer-signed MSO.
         * @param issuerNamespaces the issuer-signed data elements to return.
         * @param deviceNamespaces the device-signed data elements to return.
         * @param deviceKey a [AsymmetricKey] used to generate a signature or MAC.
         * @param errors the errors to return.
         * @param docRequestIds optional list of `DocRequest` indices satisfied by this document.
         * @return the builder.
         */
        suspend fun addDocument(
            docType: String,
            issuerAuth: CoseSign1,
            issuerNamespaces: IssuerNamespaces,
            deviceNamespaces: DeviceNamespaces,
            deviceKey: AsymmetricKey,
            errors: Map<String, Map<String, Int>> = emptyMap(),
            docRequestIds: List<Int>? = null,
        ) = apply {
            documents.add(MdocDocument.fromNamespaces(
                sessionTranscript = sessionTranscript,
                eReaderKey = eReaderKey,
                docType = docType,
                issuerAuth = issuerAuth,
                issuerNamespaces = issuerNamespaces,
                deviceNamespaces = deviceNamespaces,
                deviceKey = deviceKey,
                errors = errors,
                docRequestIds = docRequestIds,
            ))
        }

        /**
         * Low-level function to add a non-key-bound [MdocDocument] (without `deviceSigned`) to the response.
         *
         * @param docType the type of the document, e.g. `"org.multipaz.movieticket.1"`.
         * @param issuerAuth the issuer-signed MSO.
         * @param issuerNamespaces the issuer-signed data elements to return.
         * @param errors the errors to return.
         * @param docRequestIds optional list of `DocRequest` indices satisfied by this document.
         * @return the builder.
         */
        fun addKeylessDocument(
            docType: String,
            issuerAuth: CoseSign1,
            issuerNamespaces: IssuerNamespaces,
            errors: Map<String, Map<String, Int>> = emptyMap(),
            docRequestIds: List<Int>? = null,
        ) = apply {
            documents.add(MdocDocument.fromKeylessNamespaces(
                docType = docType,
                issuerAuth = issuerAuth,
                issuerNamespaces = issuerNamespaces,
                errors = errors,
                docRequestIds = docRequestIds,
            ))
        }

        /**
         * Adds an [MdocCredential] to the response.
         *
         * @param credential the [MdocCredential] to return
         * @param requestedClaims the claims in [credential] to return.
         * @param deviceNamespaces additional device-signed claims to return.
         * @param errors the errors to return.
         * @param docRequestIds optional list of `DocRequest` indices satisfied by this document.
         * @return the builder.
         */
        suspend fun addDocument(
            credential: MdocCredential,
            requestedClaims: List<MdocRequestedClaim>,
            deviceNamespaces: DeviceNamespaces = buildDeviceNamespaces {},
            errors: Map<String, Map<String, Int>> = emptyMap(),
            docRequestIds: List<Int>? = null,
        ) = apply {
            documents.add(MdocDocument.fromPresentment(
                sessionTranscript = sessionTranscript,
                eReaderKey = eReaderKey,
                credential = credential,
                requestedClaims = requestedClaims,
                deviceNamespaces = deviceNamespaces,
                errors = errors,
                docRequestIds = docRequestIds,
            ))
        }

        /**
         * Adds a Zero-Knowledge Proof to the response.
         *
         * @param zkDocument the object with the Zero-Knowledge Proof and associated data.
         * @return the builder.
         */
        fun addZkDocument(zkDocument: ZkDocument) = apply {
            zkDocuments.add(zkDocument)
        }

        /**
         * Adds encrypted documents to the response.
         *
         * @param encryptedDocuments an [EncryptedDocuments] structure.
         * @return the builder.
         */
        fun addEncryptedDocuments(encryptedDocuments: EncryptedDocuments) = apply {
            this.encryptedDocuments.add(encryptedDocuments)
        }

        /**
         * Add encrypted documents to a [DeviceResponse] being built.
         *
         * @param encryptionParameters the parameters to use including the recipient key.
         * @param docRequestIds the `DocRequest` indices satisfied by the encrypted documents.
         * @param builderAction the builder action.
         */
        suspend fun addEncryptedDocuments(
            encryptionParameters: EncryptionParameters,
            docRequestIds: List<Int>,
            builderAction: suspend EncryptedDocuments.Builder.() -> Unit
        ) {
            val versionToUse = version ?: "1.0"
            val builder = EncryptedDocuments.Builder(
                sessionTranscript = sessionTranscript,
                encryptionParameters = encryptionParameters,
                docRequestIds = docRequestIds,
                requireInnerDocRequestIds = versionToUse.mdocVersionCompareTo("1.1") >= 0,
            )
            builder.builderAction()
            addEncryptedDocuments(builder.build())
        }

        /**
         * Adds a [OtherDocument] to the response.
         *
         * @param otherDocument an [OtherDocument].
         * @return the builder.
         */
        fun addOtherDocument(
            otherDocument: OtherDocument
        ) = apply {
            this.otherDocuments.add(otherDocument)
        }

        /**
         * Adds errors to the response.
         *
         * @param documentError A map from docType to error codes.
         * @return the builder.
         */
        fun addDocumentError(
            documentError: Map<String, Int>
        ) = apply {
            documentErrors.add(documentError)
        }

        /**
         * Builds the [DeviceResponse].
         *
         * @return a [DeviceResponse] object.
         */
        fun build(): DeviceResponse {
            val versionToUse = version ?: "1.0"
            if (versionToUse.mdocVersionCompareTo("1.1") >= 0) {
                documents.forEachIndexed { index, doc ->
                    requireNotNull(doc.docRequestIds) {
                        "Document at index $index must specify 'docRequestIds' when DeviceResponse version is '$versionToUse'"
                    }
                }
                zkDocuments.forEachIndexed { index, zkDoc ->
                    requireNotNull(zkDoc.docRequestIds) {
                        "ZkDocument at index $index must specify 'docRequestIds' when DeviceResponse version is '$versionToUse'"
                    }
                }
                otherDocuments.forEachIndexed { index, otherDoc ->
                    requireNotNull(otherDoc.docRequestIds) {
                        "OtherDocument at index $index must specify 'docRequestIds' when DeviceResponse version is '$versionToUse'"
                    }
                }
            }

            val deviceResponse = DeviceResponse(
                version = versionToUse,
                status = status,
                documents_ = documents,
                zkDocuments = zkDocuments,
                encryptedDocuments = encryptedDocuments,
                otherDocuments = otherDocuments,
                documentErrors = documentErrors,
            )
            return deviceResponse
        }
    }
}

/**
 * Builds a [DeviceResponse].
 *
 * @param sessionTranscript the session transcript to use.
 * @param status the status to use in the response, for example [STATUS_OK].
 * @param eReaderKey the ephemeral reader key or `null` if not using session encryption.
 * @param version the version to use or `null` to automatically select the version.
 * @param builderAction the builder action.
 * @return a [DeviceResponse].
 */
inline fun buildDeviceResponse(
    sessionTranscript: DataItem,
    status: Int,
    eReaderKey: EcPublicKey? = null,
    version: String? = null,
    builderAction: DeviceResponse.Builder.() -> Unit
): DeviceResponse {
    val builder = DeviceResponse.Builder(
        sessionTranscript = sessionTranscript,
        status = status,
        eReaderKey = eReaderKey,
        version = version
    )
    builder.builderAction()
    return builder.build()
}
