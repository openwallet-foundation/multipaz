package org.multipaz.mdoc.response

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.Hpke
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.devicesigned.DeviceNamespaces
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DocRequest
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.util.asDocRequestIds
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.util.validateDocRequestIds
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.presentment.TransactionData
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.sdjwt.SdJwt
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.verification.DelegationPolicy
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * A structure for holding encrypted documents returned in a [DeviceResponse].
 *
 * @property enc the encapsulated key.
 * @property ciphertext the ciphertext.
 * @property docRequestIds the `DocRequest` indices in `DeviceRequest.docRequests` satisfied by
 *   the encrypted documents.
 */
@ConsistentCopyVisibility
data class EncryptedDocuments internal constructor(
    val enc: ByteString,
    val ciphertext: ByteString,
    val docRequestIds: List<Int>,
) {
    init {
        validateDocRequestIds(docRequestIds)
    }

    /**
     * Set to `true` by [DeviceResponse] when `DeviceResponse.version` is `"1.1"` or higher so
     * that [decrypt] enforces mandatory `docRequestIds` on decrypted inner documents even when
     * `deviceRequest` is omitted.
     */
    internal var requireInnerDocRequestIds: Boolean = false

    internal fun toDataItem() = buildCborMap {
        put("enc", enc)
        put("cipherText", ciphertext)
        putCborArray("docRequestIds") {
            docRequestIds.forEach { add(it) }
        }
    }

    /**
     * Decrypts the encrypted documents.
     *
     * After decryption, the same verification checks as in [DeviceResponse.verify] are performed to verify the
     * integrity of the returned documents.
     *
     * @param recipientPrivateKey the private key used for decryption.
     * @param encryptionParameters the same [EncryptionParameters] as transferred in the [DeviceRequest].
     * @param sessionTranscript the session transcript.
     * @param transactionDataList list of transaction for each document in this [EncryptedDocuments]
     * @param atTime the point in time for validating whether returned documents are valid.
     * @param deviceRequest the [DeviceRequest] to which this response is given; required when
     *   decrypting `dc+sd-jwt` documents in [EncryptedDocumentsPlaintext.otherDocuments].
     * @param documentTypeRepository optional [DocumentTypeRepository] used to resolve verifier-approved
     *   `dc+sd-jwt` `vct` aliases via [org.multipaz.documenttype.JsonDocumentType.otherVcts].
     * @param maxOtherDocumentDecompressedSize maximum allowed decompressed size in bytes for each
     *   decrypted [OtherDocument] payload. Defaults to [OtherDocument.DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @param maxTotalOtherDocumentsDecompressedSize maximum total decompressed size in bytes across
     *   all decrypted [OtherDocument] payloads. Defaults to at least
     *   [DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE].
     * @param delegation whether an SD-JWT VC in an [OtherDocument] may be a Delegated SD-JWT, and
     *   what kinds of one are accepted; `null` (the default) refuses delegation, see
     *   [OtherDocument.verifySdJwtVc]. A non-`null` policy applies to every `dc+sd-jwt` document
     *   in the decrypted response, not only ones answering a delegating type — check
     *   [org.multipaz.verification.JsonVerifiedPresentation.delegation] on each returned
     *   presentation if delegation is expected only for some of them.
     * @param requireDocRequestIds whether decrypted inner documents must include non-empty
     *   `docRequestIds` (mandatory when `DeviceResponse.version` is `"1.1"`).
     * @return a [EncryptedDocumentsPlaintext].
     */
    suspend fun decrypt(
        recipientPrivateKey: AsymmetricKey,
        encryptionParameters: EncryptionParameters,
        sessionTranscript: DataItem,
        transactionDataList: List<List<TransactionData<*>>> = emptyList(),
        atTime: Instant = Clock.System.now(),
        deviceRequest: DeviceRequest? = null,
        documentTypeRepository: DocumentTypeRepository? = null,
        maxOtherDocumentDecompressedSize: Int = OtherDocument.DEFAULT_MAX_DECOMPRESSED_SIZE,
        maxTotalOtherDocumentsDecompressedSize: Int = maxOf(
            DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE,
            maxOtherDocumentDecompressedSize
        ),
        delegation: DelegationPolicy? = null,
        requireDocRequestIds: Boolean = this.requireInnerDocRequestIds,
    ): EncryptedDocumentsPlaintext {
        require(maxOtherDocumentDecompressedSize >= 0) {
            "maxOtherDocumentDecompressedSize must be non-negative, was $maxOtherDocumentDecompressedSize"
        }
        require(maxTotalOtherDocumentsDecompressedSize >= 0) {
            "maxTotalOtherDocumentsDecompressedSize must be non-negative, was $maxTotalOtherDocumentsDecompressedSize"
        }
        if (docRequestIds.distinct().size != docRequestIds.size) {
            throw IllegalStateException("Duplicate docRequestIds $docRequestIds in EncryptedDocuments")
        }
        val encSessionTranscript = buildSessionTranscript(
            originalSessionTranscript = sessionTranscript,
            encryptionParameters = encryptionParameters
        )
        val encSessionTranscriptBytes = Cbor.encode(
            Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(encSessionTranscript))
            )
        )
        val cipherSuite = hpkeCipherSuiteForCurve(encryptionParameters.recipientPublicKey.curve)
        val plaintext = encSessionTranscriptBytes.withUnsafeByteArray { infoArr ->
            enc.withUnsafeByteArray { encArr ->
                Hpke.getDecrypter(
                    cipherSuite = cipherSuite,
                    receiverPrivateKey = recipientPrivateKey,
                    encapsulatedKey = encArr,
                    info = infoArr
                )
            }
        }.use { decrypter ->
            ciphertext.withUnsafeByteArray { ctArr ->
                decrypter.decrypt(
                    ciphertext = ctArr,
                    aad = byteArrayOf()
                )
            }
        }
        val encDocsPt = EncryptedDocumentsPlaintext.fromDataItem(Cbor.decode(plaintext.wrapAsByteStringUnsafe()))

        if (requireDocRequestIds) {
            encDocsPt.documents.forEachIndexed { index, doc ->
                val innerIds = doc.docRequestIds
                    ?: throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in decrypted Document at index $index"
                    )
                validateInnerDocRequestIds(innerIds)
            }
            encDocsPt.zkDocuments.forEachIndexed { index, zkDoc ->
                val innerIds = zkDoc.docRequestIds
                    ?: throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in decrypted ZkDocument at index $index"
                    )
                validateInnerDocRequestIds(innerIds)
            }
            encDocsPt.otherDocuments.forEachIndexed { index, otherDoc ->
                val innerIds = otherDoc.docRequestIds
                    ?: throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in decrypted OtherDocument at index $index"
                    )
                validateInnerDocRequestIds(innerIds)
            }
        }

        if (deviceRequest != null) {
            val hasAnyDocResponseEncryption = deviceRequest.docRequests.any {
                it.docRequestInfo?.docResponseEncryption != null
            }
            for (reqId in docRequestIds) {
                val req = deviceRequest.docRequests.getOrNull(reqId)
                    ?: throw IllegalStateException("Invalid docRequestId $reqId for DeviceRequest")
                if (hasAnyDocResponseEncryption &&
                    req.docRequestInfo?.docResponseEncryption != encryptionParameters
                ) {
                    throw IllegalStateException("EncryptionParameters do not match DocRequest at index $reqId")
                }
            }
        }

        encDocsPt.documents.forEachIndexed { index, document ->
            try {
                val matchedReqIds = if (deviceRequest != null) {
                    val innerIds = document.docRequestIds
                    if (innerIds != null) {
                        validateInnerDocRequestIds(innerIds)
                        for (reqId in innerIds) {
                            validateMdocAgainstDocRequest(document, reqId, deviceRequest.docRequests[reqId], deviceRequest)
                        }
                        innerIds
                    } else if (docRequestIds.size == 1) {
                        val reqId = docRequestIds.single()
                        validateMdocAgainstDocRequest(document, reqId, deviceRequest.docRequests[reqId], deviceRequest)
                        docRequestIds
                    } else {
                        val candidates = docRequestIds.filter { reqId ->
                            val req = deviceRequest.docRequests[reqId]
                            (req.docRequestInfo?.docFormat ?: "mso_mdoc") == "mso_mdoc" &&
                                req.docType == document.docType &&
                                (document.deviceAuth != null || req.allowsKeyless(deviceRequest)) &&
                                matchesMdocIssuerIdentifiers(document, req)
                        }
                        if (candidates.isEmpty()) {
                            throw IllegalStateException(
                                "Cannot resolve DocRequest for document with docType '${document.docType}' in EncryptedDocuments"
                            )
                        }
                        candidates
                    }
                } else {
                    emptyList()
                }
                val keyBindingRequired = deviceRequest == null ||
                    matchedReqIds.isEmpty() ||
                    matchedReqIds.any { !deviceRequest.docRequests[it].allowsKeyless(deviceRequest) }
                val transactionData = if (index < transactionDataList.size) {
                    transactionDataList[index]
                } else if (deviceRequest != null && documentTypeRepository != null && matchedReqIds.isNotEmpty()) {
                    resolveEncryptedMdocTransactions(document, matchedReqIds, deviceRequest, documentTypeRepository)
                } else {
                    emptyList()
                }
                if (deviceRequest != null && documentTypeRepository != null) {
                    validateSignedMdocTransactionDocRequestIds(
                        document = document,
                        allowedIds = document.docRequestIds ?: matchedReqIds,
                        deviceRequest = deviceRequest,
                        documentTypeRepository = documentTypeRepository
                    )
                }
                document.verify(
                    sessionTranscript = encSessionTranscript,
                    eReaderKey = null,
                    transactionData = transactionData,
                    atTime = atTime,
                    keyBindingRequired = keyBindingRequired,
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("Error verifying document $index in decrypted DeviceResponse", e)
            }
        }

        if (deviceRequest != null) {
            encDocsPt.zkDocuments.forEachIndexed { index, zkDocument ->
                try {
                    val innerIds = zkDocument.docRequestIds
                    if (innerIds != null) {
                        validateInnerDocRequestIds(innerIds)
                        for (reqId in innerIds) {
                            validateZkDocAgainstDocRequest(zkDocument, reqId, deviceRequest.docRequests[reqId])
                        }
                    } else {
                        val candidates = docRequestIds.filter { reqId ->
                            val req = deviceRequest.docRequests[reqId]
                            req.docType == zkDocument.documentData.docType &&
                                (req.docRequestInfo?.docFormat ?: "mso_mdoc") in listOf("mso_mdoc", "mso_mdoc_zk") &&
                                req.docRequestInfo?.zkRequest != null &&
                                req.docRequestInfo.zkRequest.systemSpecs.any {
                                    it.id == zkDocument.documentData.zkSystemSpecId
                                }
                        }
                        if (candidates.isEmpty()) {
                            throw IllegalStateException(
                                "Cannot resolve DocRequest with matching zkRequest for ZkDocument with docType '${zkDocument.documentData.docType}'"
                            )
                        }
                        if (candidates.all { reqId ->
                                val req = deviceRequest.docRequests[reqId]
                                req.hasTransactionData() && req.docRequestInfo?.alternativeDataElements.isNullOrEmpty()
                            }
                        ) {
                            throw IllegalStateException("Transaction data is not supported with ZkDocument")
                        }
                        val issuerMatching = candidates.filter { reqId ->
                            matchesZkIssuerIdentifiers(zkDocument, deviceRequest.docRequests[reqId])
                        }
                        if (issuerMatching.isEmpty()) {
                            throw IllegalStateException(
                                "ZkDocument certificate chain does not match requested issuerIdentifiers for docType '${zkDocument.documentData.docType}'"
                            )
                        }
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Error verifying zkDocument $index in decrypted DeviceResponse", e)
                }
            }
        }

        var remainingOtherDocDecompressedBytes = maxTotalOtherDocumentsDecompressedSize
        encDocsPt.otherDocuments.forEachIndexed { index, document ->
            try {
                var matchedReqIds: List<Int> = emptyList()
                val parsedSdJwt = if (document.docFormat == "dc+sd-jwt") {
                    val limit = minOf(maxOtherDocumentDecompressedSize, remainingOtherDocDecompressedBytes)
                    document.parseSdJwtPresentation(maxDecompressedSize = limit).also {
                        remainingOtherDocDecompressedBytes -= it.decompressedSize
                    }
                } else {
                    null
                }
                if (deviceRequest != null && parsedSdJwt != null) {
                    val sdJwt = parsedSdJwt.sdJwt
                    val vct = (sdJwt.jwtBody["vct"] as? JsonPrimitive)?.content
                        ?: throw IllegalStateException("OtherDocument is missing 'vct' claim")
                    val innerIds = document.docRequestIds
                    val targetIds = if (innerIds != null) {
                        validateInnerDocRequestIds(innerIds)
                        for (reqId in innerIds) {
                            validateSdJwtAgainstDocRequest(
                                sdJwt = sdJwt,
                                isKeyless = !parsedSdJwt.keyBound,
                                vct = vct,
                                reqId = reqId,
                                docRequest = deviceRequest.docRequests[reqId],
                                deviceRequest = deviceRequest,
                                documentTypeRepository = documentTypeRepository
                            )
                        }
                        innerIds
                    } else if (docRequestIds.size == 1) {
                        val reqId = docRequestIds.single()
                        validateSdJwtAgainstDocRequest(
                            sdJwt = sdJwt,
                            isKeyless = !parsedSdJwt.keyBound,
                            vct = vct,
                            reqId = reqId,
                            docRequest = deviceRequest.docRequests[reqId],
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                        docRequestIds
                    } else {
                        val candidates = docRequestIds.filter { reqId ->
                            val req = deviceRequest.docRequests[reqId]
                            req.docRequestInfo?.docFormat == "dc+sd-jwt" &&
                                (parsedSdJwt.keyBound || req.allowsKeyless(deviceRequest)) &&
                                sdJwtVctMatchesDocRequest(vct, req, deviceRequest, documentTypeRepository) &&
                                matchesSdJwtIssuerIdentifiers(sdJwt, req)
                        }
                        if (candidates.isEmpty()) {
                            throw IllegalStateException(
                                "Cannot resolve DocRequest for OtherDocument with vct '$vct' in EncryptedDocuments"
                            )
                        }
                        candidates
                    }
                    matchedReqIds = targetIds
                    val signedBody = parsedSdJwt.signedBody
                    if (signedBody != null && documentTypeRepository != null) {
                        validateSignedSdJwtTransactionDocRequestIds(
                            signedBody = signedBody,
                            allowedIds = document.docRequestIds ?: targetIds,
                            deviceRequest = deviceRequest,
                            documentTypeRepository = documentTypeRepository
                        )
                    }
                }
                val keyBindingRequired = deviceRequest == null ||
                    matchedReqIds.isEmpty() ||
                    matchedReqIds.any { !deviceRequest.docRequests[it].allowsKeyless(deviceRequest) }
                val transactionData = if (index < transactionDataList.size) {
                    transactionDataList[index]
                } else if (deviceRequest != null && documentTypeRepository != null && matchedReqIds.isNotEmpty()) {
                    resolveEncryptedSdJwtTransactions(
                        signedBody = parsedSdJwt?.signedBody,
                        reqIds = matchedReqIds,
                        deviceRequest = deviceRequest,
                        documentTypeRepository = documentTypeRepository
                    )
                } else {
                    emptyList()
                }
                document.verify(
                    sessionTranscript = encSessionTranscript,
                    eReaderKey = null,
                    transactionData = transactionData,
                    atTime = atTime,
                    keyBindingRequired = keyBindingRequired,
                    maxDecompressedSize = maxOtherDocumentDecompressedSize,
                    parsedSdJwt = parsedSdJwt,
                    delegation = delegation,
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("Error verifying otherDocument $index in decrypted DeviceResponse", e)
            }
        }

        return encDocsPt
    }

    private fun validateInnerDocRequestIds(innerIds: List<Int>) {
        if (innerIds.distinct().size != innerIds.size) {
            throw IllegalStateException("Duplicate docRequestIds $innerIds in decrypted document")
        }
        if (!innerIds.all { it in docRequestIds }) {
            throw IllegalStateException(
                "Decrypted document docRequestIds $innerIds is not a subset of EncryptedDocuments docRequestIds $docRequestIds"
            )
        }
    }

    /**
     * A builder for [EncryptedDocuments].
     *
     * @param sessionTranscript the session transcript to use.
     * @param encryptionParameters the [EncryptionParameters] to use.
     * @param docRequestIds the `DocRequest` indices satisfied by the encrypted documents.
     */
    class Builder(
        private val sessionTranscript: DataItem,
        private val encryptionParameters: EncryptionParameters,
        private val docRequestIds: List<Int>,
        private val requireInnerDocRequestIds: Boolean = false,
    ) {
        private val documents = mutableListOf<MdocDocument>()
        private val zkDocuments = mutableListOf<ZkDocument>()
        private val otherDocuments = mutableListOf<OtherDocument>()
        private var cachedEncSessionTranscript: DataItem? = null

        private suspend fun getEncSessionTranscript(): DataItem {
            cachedEncSessionTranscript?.let { return it }
            return buildSessionTranscript(
                originalSessionTranscript = sessionTranscript,
                encryptionParameters = encryptionParameters
            ).also {
                cachedEncSessionTranscript = it
            }
        }

        /**
         * Low-level function to add a [MdocDocument] to an encrypted documents structure.
         *
         * @param document the [MdocDocument] to add to the encrypted documents structure.
         * @return the builder.
         */
        fun addDocument(document: MdocDocument) = apply {
            documents.add(document)
        }

        /**
         * Low-level function to add a [MdocDocument] to an encrypted documents structure.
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
            documents.add(
                MdocDocument.fromNamespaces(
                    sessionTranscript = getEncSessionTranscript(),
                    eReaderKey = null,
                    docType = docType,
                    issuerAuth = issuerAuth,
                    issuerNamespaces = issuerNamespaces,
                    deviceNamespaces = deviceNamespaces,
                    deviceKey = deviceKey,
                    errors = errors,
                    docRequestIds = docRequestIds,
                )
            )
        }

        /**
         * Low-level function to add a non-key-bound [MdocDocument] (without `deviceSigned`) to an
         * encrypted documents structure.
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
            documents.add(
                MdocDocument.fromKeylessNamespaces(
                    docType = docType,
                    issuerAuth = issuerAuth,
                    issuerNamespaces = issuerNamespaces,
                    errors = errors,
                    docRequestIds = docRequestIds,
                )
            )
        }

        /**
         * Adds an [MdocCredential] to an encrypted documents structure.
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
            documents.add(
                MdocDocument.fromPresentment(
                    sessionTranscript = getEncSessionTranscript(),
                    eReaderKey = null,
                    credential = credential,
                    requestedClaims = requestedClaims,
                    deviceNamespaces = deviceNamespaces,
                    errors = errors,
                    docRequestIds = docRequestIds,
                )
            )
        }

        /**
         * Adds a Zero-Knowledge Proof to an encrypted documents structure.
         *
         * @param zkDocument the object with the Zero-Knowledge Proof and associated data.
         * @return the builder.
         */
        fun addZkDocument(zkDocument: ZkDocument) = apply {
            zkDocuments.add(zkDocument)
        }

        /**
         * Adds a [OtherDocument] to an encrypted documents structure.
         *
         * @param otherDocument an [OtherDocument].
         * @return the builder.
         */
        fun addOtherDocument(
            otherDocument: OtherDocument
        ) = apply {
            otherDocuments.add(otherDocument)
        }

        /**
         * Builds the [EncryptedDocuments] structure.
         *
         * @return a [EncryptedDocuments] structure.
         */
        suspend fun build(): EncryptedDocuments {
            if (requireInnerDocRequestIds) {
                documents.forEachIndexed { index, doc ->
                    val innerIds = doc.docRequestIds
                        ?: throw IllegalStateException(
                            "Missing mandatory 'docRequestIds' in encrypted Document at index $index"
                        )
                    check(innerIds.distinct().size == innerIds.size && innerIds.all { it in docRequestIds }) {
                        "Invalid inner docRequestIds $innerIds for EncryptedDocuments $docRequestIds"
                    }
                }
                zkDocuments.forEachIndexed { index, zkDoc ->
                    val innerIds = zkDoc.docRequestIds
                        ?: throw IllegalStateException(
                            "Missing mandatory 'docRequestIds' in encrypted ZkDocument at index $index"
                        )
                    check(innerIds.distinct().size == innerIds.size && innerIds.all { it in docRequestIds }) {
                        "Invalid inner docRequestIds $innerIds for EncryptedDocuments $docRequestIds"
                    }
                }
                otherDocuments.forEachIndexed { index, otherDoc ->
                    val innerIds = otherDoc.docRequestIds
                        ?: throw IllegalStateException(
                            "Missing mandatory 'docRequestIds' in encrypted OtherDocument at index $index"
                        )
                    check(innerIds.distinct().size == innerIds.size && innerIds.all { it in docRequestIds }) {
                        "Invalid inner docRequestIds $innerIds for EncryptedDocuments $docRequestIds"
                    }
                }
            }
            val encSessionTranscript = getEncSessionTranscript()
            val encSessionTranscriptBytes = Cbor.encode(
                Tagged(
                    tagNumber = Tagged.ENCODED_CBOR,
                    taggedItem = Bstr(Cbor.encode(encSessionTranscript))
                )
            )
            val encryptedDocumentsPlaintext = EncryptedDocumentsPlaintext(
                documents = documents,
                zkDocuments = zkDocuments,
                otherDocuments = otherDocuments,
            )

            val cipherSuite = hpkeCipherSuiteForCurve(encryptionParameters.recipientPublicKey.curve)
            val (encapsulatedKey, ciphertext) = encSessionTranscriptBytes.withUnsafeByteArray { infoArr ->
                Hpke.getEncrypter(
                    cipherSuite = cipherSuite,
                    receiverPublicKey = encryptionParameters.recipientPublicKey,
                    info = infoArr,
                )
            }.use { encrypter ->
                val encodedPt = Cbor.encode(encryptedDocumentsPlaintext.toDataItem())
                encrypter.encapsulatedKey to encodedPt.withUnsafeByteArray { ptArr ->
                    encrypter.encrypt(
                        plaintext = ptArr,
                        aad = byteArrayOf()
                    )
                }
            }
            return EncryptedDocuments(
                enc = encapsulatedKey,
                ciphertext = ByteString(ciphertext),
                docRequestIds = docRequestIds
            ).also {
                it.requireInnerDocRequestIds = requireInnerDocRequestIds
            }
        }
    }

    companion object {
        /**
         * Returns the ISO/IEC 18013-5 Second Edition Clause 11.6.4 Table 20 HPKE cipher suite for
         * [curve].
         */
        internal fun hpkeCipherSuiteForCurve(curve: EcCurve): Hpke.CipherSuite = when (curve) {
            EcCurve.P256 -> Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM
            EcCurve.P384 -> Hpke.CipherSuite.DHKEM_P384_HKDF_SHA384_HKDF_SHA384_AES_256_GCM
            EcCurve.P521 -> Hpke.CipherSuite.DHKEM_P521_HKDF_SHA512_HKDF_SHA512_AES_256_GCM
            else -> throw IllegalArgumentException(
                "Unsupported curve $curve for ISO/IEC 18013-5 document response encryption"
            )
        }

        /**
         * Builds the `SessionTranscript` structure used for document response encryption according
         * to ISO/IEC 18013-5 Second Edition Clauses 11.6.4 and 11.7.1:
         * ```
         * SessionTranscript = [ null, null, EncryptedDocumentsHandover ]
         * EncryptedDocumentsHandover = [
         *     "encryptedDocuments",
         *     OriginalSessionTranscriptHash,
         *     EncryptionParametersBytes
         * ]
         * ```
         * where `OriginalSessionTranscriptHash` is the SHA-256 digest of
         * `OriginalSessionTranscriptBytes` (`#6.24(bstr .cbor originalSessionTranscript)`).
         *
         * @param originalSessionTranscript the session transcript that would have been used if
         *   document response encryption had not been used.
         * @param encryptionParameters the [EncryptionParameters] from the `DocRequest`.
         * @return the `SessionTranscript` [DataItem] for the encrypted documents.
         */
        suspend fun buildSessionTranscript(
            originalSessionTranscript: DataItem,
            encryptionParameters: EncryptionParameters,
        ): DataItem {
            val originalSessionTranscriptBytes = Cbor.encode(
                Tagged(
                    tagNumber = Tagged.ENCODED_CBOR,
                    taggedItem = Bstr(Cbor.encode(originalSessionTranscript))
                )
            )
            val originalSessionTranscriptHash = originalSessionTranscriptBytes.withUnsafeByteArray {
                Crypto.digest(
                    algorithm = Algorithm.SHA256,
                    message = it
                )
            }
            val encryptionParametersBytes = Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(encryptionParameters.dataItem))
            )
            return buildCborArray {
                add(Simple.NULL)
                add(Simple.NULL)
                add(
                    buildCborArray {
                        add("encryptedDocuments")
                        add(originalSessionTranscriptHash.wrapAsByteStringUnsafe())
                        add(encryptionParametersBytes)
                    }
                )
            }
        }

        internal fun fromDataItem(dataItem: DataItem): EncryptedDocuments {
            val encItem = dataItem.getOrNull("enc")
                ?: throw IllegalArgumentException("Missing 'enc' in EncryptedDocuments")
            val cipherTextItem = dataItem.getOrNull("cipherText")
                ?: throw IllegalArgumentException("Missing 'cipherText' in EncryptedDocuments")
            val docRequestIdsItem = dataItem.getOrNull("docRequestIds")
                ?: throw IllegalArgumentException("Missing 'docRequestIds' in EncryptedDocuments")
            return EncryptedDocuments(
                enc = encItem.asBstr,
                ciphertext = cipherTextItem.asBstr,
                docRequestIds = docRequestIdsItem.asDocRequestIds()
            )
        }
    }
}

internal fun DocRequest.allowsKeyless(deviceRequest: DeviceRequest): Boolean =
    deviceRequest.version.mdocVersionCompareTo("1.1") >= 0 && docRequestInfo?.nonKeyBoundSupported == true

internal fun matchesMdocIssuerIdentifiers(
    document: MdocDocument,
    docRequest: DocRequest
): Boolean {
    val reqIssuerIds = docRequest.docRequestInfo?.issuerIdentifiers
    if (reqIssuerIds.isNullOrEmpty()) return true
    val requiredAkis = reqIssuerIds.toSet()
    return document.issuerCertChain.certificates.any { cert ->
        cert.authorityKeyIdentifier?.let { requiredAkis.contains(it) } ?: false
    }
}

internal fun validateMdocAgainstDocRequest(
    document: MdocDocument,
    reqId: Int,
    docRequest: DocRequest,
    deviceRequest: DeviceRequest,
) {
    if ((docRequest.docRequestInfo?.docFormat ?: "mso_mdoc") != "mso_mdoc") {
        throw IllegalStateException("DocRequest at index $reqId is not an mso_mdoc request")
    }
    if (document.docType != docRequest.docType) {
        throw IllegalStateException(
            "Document docType '${document.docType}' does not match DocRequest docType '${docRequest.docType}'"
        )
    }
    if (document.deviceAuth == null && !docRequest.allowsKeyless(deviceRequest)) {
        throw IllegalStateException(
            "Keyless mdoc cannot satisfy DocRequest at index $reqId because nonKeyBoundSupported is not true"
        )
    }
    if (!matchesMdocIssuerIdentifiers(document, docRequest)) {
        throw IllegalStateException(
            "Document certificate chain does not match requested issuerIdentifiers for docType '${document.docType}'"
        )
    }
}

internal fun matchesZkIssuerIdentifiers(
    zkDocument: ZkDocument,
    docRequest: DocRequest
): Boolean {
    val reqIssuerIds = docRequest.docRequestInfo?.issuerIdentifiers
    if (reqIssuerIds.isNullOrEmpty()) return true
    val requiredAkis = reqIssuerIds.toSet()
    return zkDocument.documentData.msoX5chain?.certificates?.any { cert ->
        cert.authorityKeyIdentifier?.let { requiredAkis.contains(it) } ?: false
    } == true
}

internal fun validateZkDocAgainstDocRequest(
    zkDocument: ZkDocument,
    reqId: Int,
    docRequest: DocRequest
) {
    if (docRequest.docType != zkDocument.documentData.docType ||
        (docRequest.docRequestInfo?.docFormat ?: "mso_mdoc") !in listOf("mso_mdoc", "mso_mdoc_zk") ||
        docRequest.docRequestInfo?.zkRequest == null ||
        docRequest.docRequestInfo.zkRequest.systemSpecs.none { it.id == zkDocument.documentData.zkSystemSpecId }
    ) {
        throw IllegalStateException(
            "Cannot resolve DocRequest at index $reqId with matching zkRequest for ZkDocument with docType '${zkDocument.documentData.docType}'"
        )
    }
    if (docRequest.hasTransactionData() && docRequest.docRequestInfo.alternativeDataElements.isEmpty()) {
        throw IllegalStateException("Transaction data is not supported with ZkDocument")
    }
    if (!matchesZkIssuerIdentifiers(zkDocument, docRequest)) {
        throw IllegalStateException(
            "ZkDocument certificate chain does not match requested issuerIdentifiers for docType '${zkDocument.documentData.docType}'"
        )
    }
}

internal fun sdJwtVctMatchesDocRequest(
    vct: String,
    docRequest: DocRequest,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository?
): Boolean {
    if (vct == docRequest.docType) return true
    return documentTypeRepository?.vctMatches(vct, docRequest.docType) == true &&
        deviceRequest.docRequests.none {
            it.docRequestInfo?.docFormat == "dc+sd-jwt" && it.docType == vct
        }
}

internal fun matchesSdJwtIssuerIdentifiers(
    sdJwt: SdJwt,
    docRequest: DocRequest
): Boolean {
    val reqIssuerIds = docRequest.docRequestInfo?.issuerIdentifiers
    if (reqIssuerIds.isNullOrEmpty()) return true
    val requiredAkis = reqIssuerIds.toSet()
    return sdJwt.x5c?.certificates?.any { cert ->
        cert.authorityKeyIdentifier?.let { requiredAkis.contains(it) } ?: false
    } == true
}

internal fun validateSdJwtAgainstDocRequest(
    sdJwt: SdJwt,
    isKeyless: Boolean,
    vct: String,
    reqId: Int,
    docRequest: DocRequest,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository?
) {
    if (docRequest.docRequestInfo?.docFormat != "dc+sd-jwt") {
        throw IllegalStateException("DocRequest at index $reqId is not a dc+sd-jwt request")
    }
    if (!sdJwtVctMatchesDocRequest(vct, docRequest, deviceRequest, documentTypeRepository)) {
        throw IllegalStateException(
            "OtherDocument vct '$vct' does not match DocRequest docType '${docRequest.docType}'"
        )
    }
    if (isKeyless && !docRequest.allowsKeyless(deviceRequest)) {
        throw IllegalStateException(
            "Keyless SD-JWT VC cannot satisfy DocRequest at index $reqId because nonKeyBoundSupported is not true"
        )
    }
    if (!matchesSdJwtIssuerIdentifiers(sdJwt, docRequest)) {
        throw IllegalStateException(
            "OtherDocument certificate chain does not match requested issuerIdentifiers"
        )
    }
}

internal fun resolveUnambiguousTransactionDocRequestId(
    transactionId: String,
    allowedIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository
): Int {
    val matchingIds = deviceRequest.docRequests.indices.filter { id ->
        deviceRequest.docRequests[id].getTransactionData(documentTypeRepository).any {
            it.type.identifier == transactionId
        }
    }
    if (matchingIds.isEmpty()) {
        throw IllegalStateException(
            "Transaction '$transactionId' was not requested in any DocRequest"
        )
    }
    if (matchingIds.size > 1) {
        throw IllegalStateException(
            "Transaction '$transactionId' requested in multiple DocRequests ($matchingIds), " +
                "but response omitted docRequestId"
        )
    }
    val resolvedId = matchingIds.single()
    if (resolvedId !in allowedIds) {
        throw IllegalStateException(
            "Transaction '$transactionId' resolves to DocRequest $resolvedId which is not in " +
                "document docRequestIds $allowedIds"
        )
    }
    return resolvedId
}

internal fun resolveMdocTransactionDocRequestId(
    transactionItem: DataItem,
    transactionId: String,
    allowedIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository,
    validateRequested: Boolean = true,
): Int {
    val transactionMap = transactionItem as? CborMap
        ?: throw IllegalStateException("Invalid response item for transaction '$transactionId'")
    if (!transactionMap.hasKey("docRequestId")) {
        return resolveUnambiguousTransactionDocRequestId(
            transactionId = transactionId,
            allowedIds = allowedIds,
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository
        )
    }
    val transactionDocRequestId = transactionMap.getOrNull("docRequestId") as? Uint
        ?: throw IllegalStateException("'docRequestId' is invalid for transaction '$transactionId'")
    val id = transactionDocRequestId.value.toInt()
    if (transactionDocRequestId.value != id.toULong() || id !in deviceRequest.docRequests.indices) {
        throw IllegalStateException("Invalid 'docRequestId' value ${transactionDocRequestId.value}")
    }
    if (id !in allowedIds) {
        throw IllegalStateException(
            "Signed transaction 'docRequestId' $id is not in document docRequestIds $allowedIds"
        )
    }
    if (validateRequested) {
        val requestedTxIds = deviceRequest.docRequests[id].getTransactionData(documentTypeRepository)
            .map { it.type.identifier }
            .toSet()
        if (transactionId !in requestedTxIds) {
            throw IllegalStateException("Transaction '$transactionId' was not requested in DocRequest $id")
        }
    }
    return id
}

internal fun resolveSdJwtTransactionDocRequestId(
    transactionResponse: JsonElement,
    transactionId: String,
    allowedIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository,
    validateRequested: Boolean = true,
): Int {
    val transactionObj = transactionResponse as? JsonObject
        ?: throw IllegalStateException("Invalid response object for transaction '$transactionId'")
    val docRequestIdElement = transactionObj["doc_request_id"]
        ?: return resolveUnambiguousTransactionDocRequestId(
            transactionId = transactionId,
            allowedIds = allowedIds,
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository
        )
    val transactionDocRequestId = (docRequestIdElement as? JsonPrimitive)
        ?.takeIf { !it.isString }
        ?.intOrNull
        ?: throw IllegalStateException("'doc_request_id' is invalid for transaction '$transactionId'")
    if (transactionDocRequestId !in deviceRequest.docRequests.indices) {
        throw IllegalStateException("Invalid 'doc_request_id' value $transactionDocRequestId")
    }
    if (transactionDocRequestId !in allowedIds) {
        throw IllegalStateException(
            "Signed transaction 'doc_request_id' $transactionDocRequestId is not in " +
                "document docRequestIds $allowedIds"
        )
    }
    if (validateRequested) {
        val requestedTxIds = deviceRequest.docRequests[transactionDocRequestId]
            .getTransactionData(documentTypeRepository)
            .map { it.type.identifier }
            .toSet()
        if (transactionId !in requestedTxIds) {
            throw IllegalStateException(
                "Transaction '$transactionId' was not requested in DocRequest $transactionDocRequestId"
            )
        }
    }
    return transactionDocRequestId
}

internal fun validateSignedMdocTransactionDocRequestIds(
    document: MdocDocument,
    allowedIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository
) {
    val txMap = document.deviceNamespaces.data[ISO_18013_TRANSACTION_DATA_NAMESPACE] ?: return
    for (transactionType in documentTypeRepository.transactionTypes) {
        val transactionItem = txMap[transactionType.identifier] ?: continue
        resolveMdocTransactionDocRequestId(
            transactionItem = transactionItem,
            transactionId = transactionType.identifier,
            allowedIds = allowedIds,
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository
        )
    }
}

internal fun resolveEncryptedMdocTransactions(
    document: MdocDocument,
    reqIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository
): List<TransactionData<*>> {
    val returnedTxMap = document.deviceNamespaces.data[ISO_18013_TRANSACTION_DATA_NAMESPACE]
    val returnedTxIdentifiers = returnedTxMap?.keys
    val result = mutableListOf<TransactionData<*>>()
    for (reqId in reqIds) {
        val req = deviceRequest.docRequests[reqId]
        val allTx = req.getTransactionData(documentTypeRepository)
        val requiredTx = if (req.docRequestInfo?.alternativeDataElements?.isNotEmpty() == true) {
            if (returnedTxIdentifiers != null) {
                allTx.filter { returnedTxIdentifiers.contains(it.type.identifier) }
            } else {
                emptyList()
            }
        } else {
            allTx
        }
        for (tx in requiredTx) {
            val responseItem = returnedTxMap?.get(tx.type.identifier)
            val signedId = ((responseItem as? CborMap)?.getOrNull("docRequestId") as? Uint)?.value
            if (signedId != null && signedId != reqId.toULong()) {
                throw IllegalStateException(
                    "Transaction '${tx.type.identifier}' response docRequestId $signedId " +
                        "does not match DocRequest $reqId"
                )
            }
            result.add(tx)
        }
    }
    return result
}

internal fun validateSignedSdJwtTransactionDocRequestIds(
    signedBody: JsonObject,
    allowedIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository
) {
    for (transactionType in documentTypeRepository.transactionTypes) {
        val transactionResponse = signedBody[transactionType.kbJwtResponseClaimName] ?: continue
        resolveSdJwtTransactionDocRequestId(
            transactionResponse = transactionResponse,
            transactionId = transactionType.identifier,
            allowedIds = allowedIds,
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository
        )
    }
}

internal fun resolveEncryptedSdJwtTransactions(
    signedBody: JsonObject?,
    reqIds: List<Int>,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository
): List<TransactionData<*>> {
    val result = mutableListOf<TransactionData<*>>()
    for (reqId in reqIds) {
        val req = deviceRequest.docRequests[reqId]
        val allTx = req.getTransactionData(documentTypeRepository)
        val requiredTx = if (req.docRequestInfo?.alternativeDataElements?.isNotEmpty() == true && signedBody != null) {
            allTx.filter { signedBody.containsKey(it.type.kbJwtResponseClaimName) }
        } else {
            allTx
        }
        for (tx in requiredTx) {
            val signedId = ((signedBody?.get(tx.type.kbJwtResponseClaimName) as? JsonObject)
                ?.get("doc_request_id") as? JsonPrimitive)
                ?.takeIf { !it.isString }
                ?.intOrNull
            if (signedId != null && signedId != reqId) {
                throw IllegalStateException(
                    "Transaction '${tx.type.identifier}' response doc_request_id $signedId does not match DocRequest $reqId"
                )
            }
            result.add(tx)
        }
    }
    return result
}
