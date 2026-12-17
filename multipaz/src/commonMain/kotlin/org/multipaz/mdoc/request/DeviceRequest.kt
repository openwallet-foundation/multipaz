package org.multipaz.mdoc.request

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonArrayBuilder
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonArray
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.claim.Claim
import org.multipaz.claim.MdocClaim
import org.multipaz.claim.findMatchingClaim
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.credential.Credential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.response.Iso18015ResponseException
import org.multipaz.mdoc.response.allowsKeyless
import org.multipaz.mdoc.util.MAX_MDL_AGE_OVER_ELEMENTS
import org.multipaz.mdoc.util.MDL_DOCTYPE
import org.multipaz.mdoc.util.MDL_NAMESPACE
import org.multipaz.mdoc.util.asBooleanOrNull
import org.multipaz.mdoc.util.findNearestAgeOver
import org.multipaz.mdoc.util.isMdlAgeOverElement
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.EncryptionTargetIdentity
import org.multipaz.presentment.FaceMatchingMode
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.PresentmentCredentialMatchSourceIso18013
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentPurposeHintIso18013
import org.multipaz.presentment.PresentmentRequest
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.PresentmentUseCase
import org.multipaz.presentment.PresentmentUseCaseSolution
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.canSatisfyChv1
import org.multipaz.presentment.validatedTransactions
import org.multipaz.presentment.isChv1Claim
import org.multipaz.request.Iso18013RequesterIdentity
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.RequestedClaim
import org.multipaz.request.Requester
import org.multipaz.request.RequesterIdentity
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.sdjwt.credential.computeAdditionalDisclosedClaims
import org.multipaz.util.Logger
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.generateAllPaths
import org.multipaz.util.toBase64Url
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Top-level request in ISO 18013-5.
 *
 * To construct an instance use [buildDeviceRequest].
 *
 * For a request received from a remote mdoc reader use the [DeviceRequest.Companion.fromDataItem]
 * method. Note that you will need to manually call [verifyReaderAuthentication] before accessing
 * the [readerAuthAll] or [DocRequest.readerAuth] fields for instances created this way.
 *
 * @property version the version of the device request, e.g. `1.0` or `1.1`.
 * @property docRequests the document requests embedded in the request.
 * @property deviceRequestInfo a [DeviceRequestInfo] or `null`.
 * @property readerAuthAll zero or more signatures, each covering all document requests.
 */
@ConsistentCopyVisibility
data class DeviceRequest private constructor(
    val version: String,
    val docRequests: List<DocRequest>,
    val deviceRequestInfo: DeviceRequestInfo?,
    internal val readerAuthAll_: List<CoseSign1>
) {
    init {
        if (version.mdocVersionCompareTo("1.1") >= 0) {
            if (deviceRequestInfo == null || deviceRequestInfo.useCases.isEmpty()) {
                throw IllegalArgumentException(
                    "DeviceRequest with version '$version' must include deviceRequestInfo with non-empty useCases"
                )
            }
            val referencedDocRequestIds = mutableSetOf<Int>()
            for (useCase in deviceRequestInfo.useCases) {
                for (documentSet in useCase.documentSets) {
                    for (docRequestId in documentSet.docRequestIds) {
                        if (docRequestId !in docRequests.indices) {
                            throw IllegalArgumentException(
                                "DocumentSet references out-of-range docRequestId $docRequestId (docRequests.size=${docRequests.size})"
                            )
                        }
                        referencedDocRequestIds.add(docRequestId)
                    }
                }
            }
            for (docRequestId in docRequests.indices) {
                if (docRequestId !in referencedDocRequestIds) {
                    throw IllegalArgumentException(
                        "DocRequest at index $docRequestId is not referenced by any DocumentSet in useCases"
                    )
                }
            }
        }
        val seenZkSystemSpecs = mutableMapOf<String, ZkSystemSpec>()
        docRequests.forEachIndexed { docRequestIndex, docRequest ->
            docRequest.docRequestInfo?.docResponseEncryption?.matchSameDocuments?.let { targetId ->
                require(targetId in docRequests.indices) {
                    "DocRequest at index $docRequestIndex has matchSameDocuments=$targetId out of range " +
                        "(docRequests.size=${docRequests.size})"
                }
                require(targetId != docRequestIndex) {
                    "DocRequest at index $docRequestIndex has matchSameDocuments referencing itself ($targetId)"
                }
            }
            docRequest.docRequestInfo?.let { info ->
                if (info.dataElementIdentifierMapping.isNotEmpty()) {
                    require(
                        docRequest.nameSpaces.keys.all {
                            it == "_" || it == ISO_18013_TRANSACTION_DATA_NAMESPACE
                        }
                    ) {
                        "DocRequest at index $docRequestIndex with dataElementIdentifierMapping must only use " +
                            "namespace '_' or '$ISO_18013_TRANSACTION_DATA_NAMESPACE' " +
                            "(was ${docRequest.nameSpaces.keys})"
                    }
                    val missingElements = mutableListOf<String>()
                    docRequest.nameSpaces["_"]?.keys?.forEach { elementId ->
                        if (elementId !in info.dataElementIdentifierMapping) {
                            missingElements.add(elementId)
                        }
                    }
                    info.alternativeDataElements.forEach { altSet ->
                        val reqNs = altSet.requestedElement.namespace
                        require(reqNs == "_" || reqNs == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                            "DocRequest at index $docRequestIndex alternativeDataElements must use namespace '_' " +
                                "when dataElementIdentifierMapping is present"
                        }
                        if (reqNs == "_" &&
                            altSet.requestedElement.dataElement !in info.dataElementIdentifierMapping
                        ) {
                            missingElements.add(altSet.requestedElement.dataElement)
                        }
                        altSet.alternativeElementSets.forEach { refs ->
                            refs.forEach { ref ->
                                require(ref.namespace == "_" || ref.namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                                    "DocRequest at index $docRequestIndex alternativeDataElements must use " +
                                        "namespace '_' when dataElementIdentifierMapping is present"
                                }
                                if (ref.namespace == "_" &&
                                    ref.dataElement !in info.dataElementIdentifierMapping
                                ) {
                                    missingElements.add(ref.dataElement)
                                }
                            }
                        }
                    }
                    require(missingElements.isEmpty()) {
                        "DocRequest at index $docRequestIndex is missing dataElementIdentifierMapping entries " +
                            "for: ${missingElements.distinct()}"
                    }
                }
            }
            val specs = docRequest.docRequestInfo?.zkRequest?.systemSpecs ?: return@forEachIndexed
            for (spec in specs) {
                val existing = seenZkSystemSpecs.put(spec.id, spec)
                if (existing != null && existing != spec) {
                    throw IllegalArgumentException(
                        "Conflicting ZkSystemSpec definitions for zkSystemId '${spec.id}'"
                    )
                }
            }
        }
    }

    internal var readerAuthAllVerified: Boolean = false

    /**
     * the ReaderAuthAll for the device request or empty if ReaderAuthAll is not used.
     *
     * @throws IllegalStateException if this is accessed before [verifyReaderAuthentication] is called
     *   for instances constructed ia [DeviceRequest.Companion.fromDataItem].
     */
    val readerAuthAll: List<CoseSign1>
        get() {
            if (!readerAuthAllVerified) {
                throw IllegalStateException("readerAuthAll not verified")
            }
            return readerAuthAll_
        }

    /**
     * Verifies reader authentication.
     *
     * Note that this method does not perform X.509 CRL or OCSP revocation checking on reader
     * certificate chains; the caller is expected to check certificate revocation separately
     * (e.g., via [org.multipaz.crypto.X509Crl]) when required.
     *
     * @param sessionTranscript the session transcript to use.
     * @param atTime the point in time at which to validate reader certificate chains.
     * @throws SignatureVerificationException if reader authentication fails.
     */
    @Throws(SignatureVerificationException::class, CancellationException::class)
    suspend fun verifyReaderAuthentication(
        sessionTranscript: DataItem,
        atTime: Instant = Clock.System.now(),
    ) {
        if (readerAuthAll_.isNotEmpty()) {
            val readerAuthenticationAll = buildCborArray {
                add("ReaderAuthenticationAll")
                add(sessionTranscript)
                addCborArray {
                    docRequests.forEach { add(it.itemsRequestBytes) }
                }
                if (deviceRequestInfo != null) {
                    add(Tagged(
                        tagNumber = Tagged.ENCODED_CBOR,
                        taggedItem = Bstr(Cbor.encode(deviceRequestInfo.dataItem))
                    ))
                } else {
                    add(Simple.NULL)
                }
            }
            val readerAuthenticationAllBytes =
                Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(readerAuthenticationAll))))
            readerAuthAll_.forEachIndexed { readerAuthAllIndex, readerAuthAllSignature ->
                try {
                    val certChain = (
                            readerAuthAllSignature.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                                ?: readerAuthAllSignature.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                            )!!.asX509CertChain
                    val alg = Algorithm.fromCoseAlgorithmIdentifier(
                        readerAuthAllSignature.protectedHeaders[
                            CoseNumberLabel(Cose.COSE_LABEL_ALG)
                        ]!!.asNumber.toInt()
                    )
                    val x5tLabel = Cose.COSE_LABEL_X5T.toCoseLabel
                    if (x5tLabel in readerAuthAllSignature.protectedHeaders &&
                        x5tLabel in readerAuthAllSignature.unprotectedHeaders
                    ) {
                        throw IllegalArgumentException(
                            "COSE x5t cannot appear in both protected and unprotected headers"
                        )
                    }
                    (readerAuthAllSignature.protectedHeaders[x5tLabel]
                        ?: readerAuthAllSignature.unprotectedHeaders[x5tLabel])?.let { x5tItem ->
                        certChain.certificates.first().verifyCoseX5t(x5tItem)
                    }
                    certChain.validate(validateAt = atTime)
                    Cose.coseSign1Check(
                        publicKey = certChain.certificates.first().publicKey,
                        detachedData = readerAuthenticationAllBytes,
                        signature = readerAuthAllSignature,
                        signatureAlgorithm = alg
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw SignatureVerificationException(
                        message = "Error verifying ReaderAuthAll at index $readerAuthAllIndex",
                        cause = e
                    )
                }
            }
        }
        readerAuthAllVerified = true

        docRequests.forEachIndexed { docRequestIndex, docRequest ->
            if (docRequest.readerAuth_ != null) {
                try {
                    val certChain = docRequest.readerAuthCertChain!!
                    val x5tLabel = Cose.COSE_LABEL_X5T.toCoseLabel
                    if (x5tLabel in docRequest.readerAuth_.protectedHeaders &&
                        x5tLabel in docRequest.readerAuth_.unprotectedHeaders
                    ) {
                        throw IllegalArgumentException(
                            "COSE x5t cannot appear in both protected and unprotected headers"
                        )
                    }
                    (docRequest.readerAuth_.protectedHeaders[x5tLabel]
                        ?: docRequest.readerAuth_.unprotectedHeaders[x5tLabel])?.let { x5tItem ->
                        certChain.certificates.first().verifyCoseX5t(x5tItem)
                    }
                    certChain.validate(validateAt = atTime)
                    val readerAuthentication = buildCborArray {
                        add("ReaderAuthentication")
                        add(sessionTranscript)
                        add(docRequest.itemsRequestBytes)
                    }
                    val readerAuthenticationBytes =
                        Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(readerAuthentication))))
                    Cose.coseSign1Check(
                        publicKey = certChain.certificates.first().publicKey,
                        detachedData = readerAuthenticationBytes,
                        signature = docRequest.readerAuth_,
                        signatureAlgorithm = docRequest.readerAuthAlgorithm!!
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw SignatureVerificationException(
                        message = "Error verifying reader authentication for DocRequest at index $docRequestIndex",
                        cause = e
                    )
                }
            }
            docRequest.readerAuthVerified = true
        }
    }

    /**
     * Compares two [DeviceRequest] instances and checks if they are similar in structure,
     * including signing structure (protected headers, unprotected headers, and certificate
     * chain except for single-use leaf certificate rotation and its `x5t` digest under the
     * same CA), ignoring session-transcript-dependent signatures.
     *
     * This is used to check if two requests from different sessions (either 18013-5 proximity
     * or 18013-7 Annex A or C) are the same.
     *
     * @param otherDeviceRequest the other [DeviceRequest] to compare against.
     * @return `true` if the requests are structurally equivalent, `false` otherwise.
     */
    fun isStructurallyEquivalent(otherDeviceRequest: DeviceRequest): Boolean {
        if (version != otherDeviceRequest.version) return false
        if (deviceRequestInfo != otherDeviceRequest.deviceRequestInfo) return false
        if (docRequests.size != otherDeviceRequest.docRequests.size) return false
        for (i in docRequests.indices) {
            if (!docRequests[i].isStructurallyEquivalent(otherDeviceRequest.docRequests[i])) {
                return false
            }
        }
        if (readerAuthAll_.size != otherDeviceRequest.readerAuthAll_.size) return false
        for (i in readerAuthAll_.indices) {
            val auth1 = readerAuthAll_[i]
            val auth2 = otherDeviceRequest.readerAuthAll_[i]
            if (!auth1.isReaderAuthStructurallyEquivalent(auth2)) return false
        }
        return true
    }

    internal suspend fun isSameAuthenticatedReader(
        otherDeviceRequest: DeviceRequest,
        source: PresentmentSource,
    ): Boolean {
        if (!isStructurallyEquivalent(otherDeviceRequest)) {
            Logger.w(TAG, "DeviceRequest instances are not structurally equivalent")
            return false
        }
        suspend fun checkChainPair(
            chain1: X509CertChain?,
            chain2: X509CertChain?,
            context: String,
        ): Boolean {
            if (chain1 == chain2) {
                return true
            }
            if (chain1 == null || chain2 == null) {
                Logger.w(TAG, "Reader auth certificate chain presence mismatch for $context")
                return false
            }
            try {
                chain1.validate()
                chain2.validate()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.w(TAG, "Reader auth certificate chain validation failed for $context", e)
                return false
            }
            val trust1 = source.resolveTrust(
                Requester(requesterIdentities = listOf(Iso18013RequesterIdentity(certChain = chain1)))
            )
            val trust2 = source.resolveTrust(
                Requester(requesterIdentities = listOf(Iso18013RequesterIdentity(certChain = chain2)))
            )
            if ((trust1 != null) != (trust2 != null)) {
                Logger.w(
                    TAG,
                    "Reader trust mismatch for $context (trusted=${trust1 != null} vs ${trust2 != null})"
                )
                return false
            }
            if (trust1 != null && trust2 != null && trust1.trustMetadata != trust2.trustMetadata) {
                Logger.w(
                    TAG,
                    "Reader trust metadata mismatch for $context " +
                        "('${trust1.trustMetadata.displayName}' vs '${trust2.trustMetadata.displayName}')"
                )
                return false
            }
            if (chain1.certificates.size <= 1 && trust1 == null) {
                val subject = chain1.certificates.firstOrNull()?.subject?.name
                Logger.w(
                    TAG,
                    "Reader rotated single-use leaf certificate for $context (subject=$subject) " +
                        "with a single-certificate x5chain from an untrusted CA; cannot verify " +
                        "both certificates were issued by the same CA"
                )
                return false
            }
            return true
        }

        for (i in docRequests.indices) {
            if (!checkChainPair(
                    docRequests[i].readerAuthCertChain,
                    otherDeviceRequest.docRequests[i].readerAuthCertChain,
                    "docRequests[$i]"
                )
            ) {
                return false
            }
        }
        val x5chainLabel = Cose.COSE_LABEL_X5CHAIN.toCoseLabel
        for (i in readerAuthAll_.indices) {
            val chain1 = (readerAuthAll_[i].protectedHeaders[x5chainLabel]
                ?: readerAuthAll_[i].unprotectedHeaders[x5chainLabel])?.asX509CertChain
            val chain2 = (otherDeviceRequest.readerAuthAll_[i].protectedHeaders[x5chainLabel]
                ?: otherDeviceRequest.readerAuthAll_[i].unprotectedHeaders[x5chainLabel])?.asX509CertChain
            if (!checkChainPair(chain1, chain2, "readerAuthAll[$i]")) {
                return false
            }
        }
        return true
    }

    /**
     * Generates CBOR compliant with the CDDL for `DeviceRequest` according to ISO 18013-5.
     *
     * @return a [DataItem].
     */
    fun toDataItem() = buildCborMap {
        put("version", version)
        putCborArray("docRequests") {
            docRequests.forEach {
                add(it.toDataItem())
            }
        }
        deviceRequestInfo?.let {
            put("deviceRequestInfo", Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(it.dataItem))
            ))
        }
        if (readerAuthAll_.isNotEmpty()) {
            putCborArray("readerAuthAll") {
                readerAuthAll_.forEach {
                    add(it.toDataItem())
                }
            }
        }
    }

    companion object {
        private const val TAG = "DeviceRequest"
        private const val MAX_CLAIM_PERMUTATIONS = 1024L

        /**
         * Parses CBOR compliant with the CDDL for `DeviceRequest` according to ISO 18013-5.
         *
         * @param dataItem the CBOR with data.
         * @return a [DeviceRequest].
         */
        fun fromDataItem(dataItem: DataItem): DeviceRequest {
            val version = dataItem["version"].asTstr
            val docRequests = dataItem["docRequests"].asArray.mapIndexed { index, docRequestDataItem ->
                DocRequest.fromDataItem(
                    dataItem = docRequestDataItem,
                    docRequestId = index
                )
            }
            val deviceRequestInfo = dataItem.getOrNull("deviceRequestInfo")?.let {
                if (version.mdocVersionCompareTo("1.1") >= 0) {
                    DeviceRequestInfo(it.asTaggedEncodedCbor)
                } else {
                    Logger.w(TAG, "Ignoring deviceRequestInfo field since version is less than 1.1")
                    null
                }
            }
            val readerAuthAll = dataItem.getOrNull("readerAuthAll")?.let {
                if (version.mdocVersionCompareTo("1.1") >= 0) {
                    it.asArray.map { elem -> elem.asCoseSign1 }
                } else {
                    Logger.w(TAG, "Ignoring readerAuthAll field since version is less than 1.1")
                    emptyList()
                }
            } ?: emptyList()
            return DeviceRequest(
                version = version,
                docRequests = docRequests,
                deviceRequestInfo = deviceRequestInfo,
                readerAuthAll_ = readerAuthAll
            )
        }
    }

    /**
     * A builder for [DeviceRequest].
     *
     * @property sessionTranscript the `SessionTranscript` CBOR.
     * @property deviceRequestInfo a [DeviceRequestInfo] or `null`.
     * @property version the version to use or `null` to automatically determine which version to use.
     */
    class Builder(
        private val sessionTranscript: DataItem,
        private var deviceRequestInfo: DeviceRequestInfo? = null,
        private val version: String? = null,
    ) {
        private val docRequests = mutableListOf<DocRequest>()
        private val readerAuthAll = mutableListOf<CoseSign1>()

        private fun shouldIncludeX5t(
            effectiveDocRequestInfo: DocRequestInfo? = null,
        ): Boolean {
            if (version != null) {
                return version.mdocVersionCompareTo("1.1") >= 0
            }
            return deviceRequestInfo != null ||
                effectiveDocRequestInfo?.isUsingSecondEditionFeature() == true ||
                docRequests.any { it.docRequestInfo?.isUsingSecondEditionFeature() == true }
        }

        private suspend fun createReaderAuthSignature(
            itemsRequestBytes: DataItem,
            effectiveDocRequestInfo: DocRequestInfo?,
            readerKey: AsymmetricKey.X509Compatible,
        ): CoseSign1 {
            val readerAuthentication = buildCborArray {
                add("ReaderAuthentication")
                add(sessionTranscript)
                add(itemsRequestBytes)
            }
            val readerAuthenticationBytes =
                Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(readerAuthentication))))
            val protectedHeaders = mutableMapOf<CoseLabel, DataItem>()
            // ISO 18013-5 requires use of non-fully-specified algorithms for EC curves, e.g. -7 instead of -9
            val signatureAlgorithm = readerKey.algorithm.curve?.defaultSigningAlgorithm ?: readerKey.algorithm
            protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel] =
                signatureAlgorithm.coseAlgorithmIdentifier!!.toDataItem()
            val unprotectedHeaders = mutableMapOf<CoseLabel, DataItem>()
            val emitX5t = shouldIncludeX5t(effectiveDocRequestInfo = effectiveDocRequestInfo)
            readerKey.certChain?.let {
                if (emitX5t) {
                    protectedHeaders[Cose.COSE_LABEL_X5T.toCoseLabel] = it.toCoseX5t()
                }
                unprotectedHeaders.put(Cose.COSE_LABEL_X5CHAIN.toCoseLabel, it.toCoseX5Chain(excludeRoot = true))
            }
            return Cose.coseSign1Sign(
                signingKey = readerKey,
                message = readerAuthenticationBytes,
                includeMessageInPayload = false,
                protectedHeaders = protectedHeaders,
                unprotectedHeaders = unprotectedHeaders,
            )
        }

        /**
         * Adds a document request to the builder.
         *
         * @param docType the document type to request.
         * @param nameSpaces the namespaces, data elements, and intent-to-retain values.
         * @param docRequestInfo a [DocRequestInfo] with additional information or `null`.
         * @return the builder.
         */
        fun addDocRequest(
            docType: String,
            nameSpaces: Map<String, Map<String, Boolean>>,
            docRequestInfo: DocRequestInfo? = null,
        ): Builder {
            check(readerAuthAll.isEmpty()) {
                "Cannot call addDocRequest() after addReaderAuthAll()"
            }
            require(!(docType == "org.iso.18013.5.1.mDL" && docRequestInfo?.nonKeyBoundSupported == true)) {
                "nonKeyBoundSupported cannot be true for org.iso.18013.5.1.mDL"
            }
            val docRequestInfoDataItem = docRequestInfo?.toDataItem()?.takeIf { it.asMap.isNotEmpty() }
            val effectiveDocRequestInfo = if (docRequestInfoDataItem != null) docRequestInfo else null
            val itemsRequest = buildCborMap {
                put("docType", docType)
                putCborMap("nameSpaces") {
                    for ((namespaceName, dataElementMap) in nameSpaces) {
                        putCborMap(namespaceName) {
                            for ((dataElementName, intentToRetain) in dataElementMap) {
                                put(dataElementName, intentToRetain)
                            }
                        }
                    }
                }
                if (docRequestInfoDataItem != null) {
                    put("requestInfo", docRequestInfoDataItem)
                }
            }
            val itemsRequestBytes = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(itemsRequest)))
            docRequests.add(
                DocRequest(
                    docType = docType,
                    nameSpaces = nameSpaces,
                    docRequestInfo = effectiveDocRequestInfo,
                    docRequestId = docRequests.size,
                    readerAuth_ = null,
                    itemsRequestBytes = itemsRequestBytes
                )
            )
            return this
        }

        /**
         * Adds a document request to the builder.
         *
         * If reader authentication is used, the certificate chain has more than one certificate,
         * and the last certificate is a root certificate (self-signed), it is excluded.
         *
         * @param docType the document type to request.
         * @param nameSpaces the namespaces, data elements, and intent-to-retain values.
         * @param docRequestInfo a [DocRequestInfo] with additional information or `null`.
         * @param readerKey the key to sign with and its certificate chain or `null` to not use reader auth.
         *   If the certificate chain has more than one certificate, and the last certificate is a root
         *   certificate (self-signed), it is excluded.
         * @return the builder.
         */
        suspend fun addDocRequest(
            docType: String,
            nameSpaces: Map<String, Map<String, Boolean>>,
            docRequestInfo: DocRequestInfo? = null,
            readerKey: AsymmetricKey.X509Compatible? = null,
        ): Builder {
            check(readerAuthAll.isEmpty()) {
                "Cannot call addDocRequest() after addReaderAuthAll()"
            }
            require(!(docType == "org.iso.18013.5.1.mDL" && docRequestInfo?.nonKeyBoundSupported == true)) {
                "nonKeyBoundSupported cannot be true for org.iso.18013.5.1.mDL"
            }
            val docRequestInfoDataItem = docRequestInfo?.toDataItem()?.takeIf { it.asMap.isNotEmpty() }
            val effectiveDocRequestInfo = if (docRequestInfoDataItem != null) docRequestInfo else null
            val itemsRequest = buildCborMap {
                put("docType", docType)
                putCborMap("nameSpaces") {
                    for ((namespaceName, dataElementMap) in nameSpaces) {
                        putCborMap(namespaceName) {
                            for ((dataElementName, intentToRetain) in dataElementMap) {
                                put(dataElementName, intentToRetain)
                            }
                        }
                    }
                }
                if (docRequestInfoDataItem != null) {
                    put("requestInfo", docRequestInfoDataItem)
                }
            }
            val itemsRequestBytes = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(itemsRequest)))

            val readerAuth = readerKey?.let {
                createReaderAuthSignature(
                    itemsRequestBytes = itemsRequestBytes,
                    effectiveDocRequestInfo = effectiveDocRequestInfo,
                    readerKey = it,
                )
            }
            docRequests.add(DocRequest(
                docType = docType,
                nameSpaces = nameSpaces,
                docRequestInfo = effectiveDocRequestInfo,
                docRequestId = docRequests.size,
                readerAuth_ = readerAuth,
                itemsRequestBytes = itemsRequestBytes,
            ))
            return this
        }

        /**
         * Signs all unsigned [DocRequest] entries added so far using per-document
         * `ReaderAuthentication` (`readerAuth`).
         *
         * If the certificate chain has more than one certificate, and the last certificate is a
         * root certificate (self-signed), it is excluded.
         *
         * @param readerKey the key to sign with and its certificate chain.
         * @return the builder.
         * @throws IllegalStateException if [addReaderAuthAll] has already been called.
         * @throws CancellationException if the coroutine is cancelled.
         */
        @Throws(IllegalStateException::class, CancellationException::class)
        suspend fun signDocRequests(
            readerKey: AsymmetricKey.X509Compatible,
        ): Builder {
            check(readerAuthAll.isEmpty()) {
                "Cannot call signDocRequests() after addReaderAuthAll()"
            }
            for (i in docRequests.indices) {
                val existing = docRequests[i]
                if (existing.readerAuth_ == null) {
                    val sig = createReaderAuthSignature(
                        itemsRequestBytes = existing.itemsRequestBytes,
                        effectiveDocRequestInfo = existing.docRequestInfo,
                        readerKey = readerKey,
                    )
                    docRequests[i] = existing.copy(readerAuth_ = sig)
                }
            }
            return this
        }

        /**
         * Sets [DeviceRequestInfo] to use.
         *
         * This overrides the [DeviceRequestInfo] set in the [DeviceRequest.Builder] constructor.
         *
         * @param deviceRequestInfo the [DeviceRequestInfo] to use or `null` to not use a [DeviceRequestInfo].
         * @return the builder.
         */
        fun setDeviceRequestInfo(deviceRequestInfo: DeviceRequestInfo? = null): Builder {
            check(readerAuthAll.isEmpty()) {
                "Cannot call setDeviceRequestInfo() after addReaderAuthAll()"
            }
            this.deviceRequestInfo = deviceRequestInfo
            return this
        }

        /**
         * Adds a signature over the entire request.
         *
         * If the certificate chain has more than one certificate, and the last certificate is a root
         * certificate (self-signed), it is excluded.
         *
         * After calling this, [addDocRequest] must not be called.
         *
         * @param readerKey the key to sign with and its certificate chain. If the certificate chain
         *   has more than one certificate, and the last certificate is a root certificate
         *   (self-signed), it is excluded.
         * @return the builder.
         */
        suspend fun addReaderAuthAll(readerKey: AsymmetricKey.X509Compatible): Builder {
            val readerAuthenticationAll = buildCborArray {
                add("ReaderAuthenticationAll")
                add(sessionTranscript)
                addCborArray {
                    docRequests.forEach {
                        add(it.itemsRequestBytes)
                    }
                }
                deviceRequestInfo?.let {
                    add(Tagged(
                        tagNumber = Tagged.ENCODED_CBOR,
                        taggedItem = Bstr(Cbor.encode(it.dataItem))
                    ))
                } ?: add(Simple.NULL)
            }
            val readerAuthenticationAllBytes = Cbor.encode(item = Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(readerAuthenticationAll)
                ))
            )
            val protectedHeaders = mutableMapOf<CoseLabel, DataItem>()
            // ISO 18013-5 requires use of non-fully-specified algorithms for EC curves, e.g. -7 instead of -9
            val signatureAlgorithm = readerKey.algorithm.curve?.defaultSigningAlgorithm ?: readerKey.algorithm
            protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel] = signatureAlgorithm.coseAlgorithmIdentifier!!.toDataItem()
            val unprotectedHeaders = mutableMapOf<CoseLabel, DataItem>()
            readerKey.certChain?.let {
                protectedHeaders[Cose.COSE_LABEL_X5T.toCoseLabel] = it.toCoseX5t()
                unprotectedHeaders.put(Cose.COSE_LABEL_X5CHAIN.toCoseLabel, it.toCoseX5Chain(excludeRoot = true))
            }
            val signature = Cose.coseSign1Sign(
                signingKey = readerKey,
                message = readerAuthenticationAllBytes,
                includeMessageInPayload = false,
                protectedHeaders = protectedHeaders,
                unprotectedHeaders = unprotectedHeaders,
            )
            readerAuthAll.add(signature)
            return this
        }

        /**
         * Builds the [DeviceRequest].
         *
         * Automatically selects version `"1.1"` when Second Edition features (`readerAuthAll`,
         * [DeviceRequestInfo], or Second Edition [DocRequestInfo] fields) are used and no explicit
         * version was specified, or `"1.0"` otherwise.
         *
         * @return the built [DeviceRequest].
         * @throws IllegalArgumentException if an explicit version earlier than `"1.1"` is
         *   specified while Second Edition features are used.
         */
        fun build(): DeviceRequest {
            val totalMdlAgeOverRequested = docRequests.sumOf { docRequest ->
                val docFormat = docRequest.docRequestInfo?.docFormat ?: "mso_mdoc"
                if (docRequest.docType == MDL_DOCTYPE && docFormat != "dc+sd-jwt") {
                    docRequest.nameSpaces[MDL_NAMESPACE]?.keys?.count { elementName ->
                        isMdlAgeOverElement(MDL_DOCTYPE, MDL_NAMESPACE, elementName)
                    } ?: 0
                } else {
                    0
                }
            }
            if (totalMdlAgeOverRequested > MAX_MDL_AGE_OVER_ELEMENTS) {
                Logger.w(
                    TAG,
                    "DeviceRequest requests $totalMdlAgeOverRequested age_over_NN data elements " +
                        "for $MDL_DOCTYPE; ISO/IEC 18013-5 Clause 12.4.6 allows at most $MAX_MDL_AGE_OVER_ELEMENTS"
                )
            }
            val docRequestsUsingSecondEditionFeature = docRequests.any {
                it.docRequestInfo?.isUsingSecondEditionFeature() == true
            }
            val usesSecondEditionFeature =
                readerAuthAll.isNotEmpty() || deviceRequestInfo != null || docRequestsUsingSecondEditionFeature
            val versionToUse = version ?: if (usesSecondEditionFeature) "1.1" else "1.0"
            if (versionToUse.mdocVersionCompareTo("1.1") < 0 && usesSecondEditionFeature) {
                throw IllegalArgumentException(
                    "DeviceRequest version '$versionToUse' cannot be used with Second Edition features"
                )
            }
            val deviceRequest = DeviceRequest(
                version = versionToUse,
                docRequests = docRequests,
                deviceRequestInfo = deviceRequestInfo,
                readerAuthAll_ = readerAuthAll
            )
            deviceRequest.readerAuthAllVerified = true
            deviceRequest.docRequests.forEach {
                it.readerAuthVerified = true
            }
            return deviceRequest
        }
    }

    private data class DocRequestMatch(
        val credential: Credential,
        val claims: Map<RequestedClaim, Claim>,
        val docRequest: DocRequest,
        val transactionData: List<TransactionData<*>>,
        val faceMatchNeeded: Boolean = false,
        val chv1Requested: Boolean = false,
    )

    private data class DocRequestResult(
        val docRequest: DocRequest,
        val matches: List<DocRequestMatch>,
        val failureReason: String? = null,
    )

    private data class ClaimMatchResult(
        val match: DocRequestMatch?,
        val failureReason: String? = null,
    )

    /**
     * Executes the ISO 18013-5 request against a [PresentmentSource].
     *
     * If successful, this returns a [PresentmentData] which can be used in
     * an user interface for the user to select which combination of credentials to return, see
     * [Consent] composable in `multipaz-compose` and [Consent] view in `multipaz-swift` for examples
     * of how to do this.
     *
     * If the query cannot be satisfied, [Iso18015ResponseException] is thrown.
     *
     * @param presentmentSource the [PresentmentSource] to use as a source of truth for presentment.
     * @param keyAgreementPossible if non-empty, a credential using Key Agreement may be returned provided
     *   its private key is using one of the given curves.
     * @param requesterIdentities additional identities of the requester used for matching reader identifiers, if any.
     * @param atTime the point in time at which to validate `docResponseEncryption` certificate chains.
     * @param appId optional application identifier of the caller.
     * @param origin optional origin of the caller.
     * @return the resulting [PresentmentData] if the query was successful.
     * @throws [Iso18015ResponseException] if it's not possible satisfy the query.
     * @throws [IllegalStateException] if reader authentication signatures have not been verified.
     */
    @Throws(Iso18015ResponseException::class, CancellationException::class, IllegalStateException::class)
    suspend fun execute(
        presentmentSource: PresentmentSource,
        keyAgreementPossible: List<EcCurve> = emptyList(),
        requesterIdentities: List<RequesterIdentity> = emptyList(),
        atTime: Instant = Clock.System.now(),
        appId: String? = null,
        origin: String? = null,
    ): PresentmentData {
        for (docRequest in docRequests) {
            if (docRequest.readerAuth_ != null && !docRequest.readerAuthVerified) {
                throw IllegalStateException("DocRequest readerAuth not verified")
            }
        }
        if (readerAuthAll_.isNotEmpty() && !readerAuthAllVerified) {
            throw IllegalStateException("DeviceRequest readerAuthAll not verified")
        }
        val effectiveRequesterIdentities = requesterIdentities.ifEmpty { getRequesterIdentities() }
        val trustedIdentityCache = mutableMapOf<RequesterIdentity, Boolean>()
        suspend fun isTrustedIdentity(identity: RequesterIdentity): Boolean {
            return trustedIdentityCache.getOrPut(identity) {
                presentmentSource.resolveTrust(
                    Requester(
                        requesterIdentities = listOf(identity),
                        appId = appId,
                        origin = origin,
                    )
                ) != null
            }
        }
        val faceMatchingModeCache = mutableMapOf<String, FaceMatchingMode>()
        suspend fun getOrComputeFaceMatchingMode(credential: Credential): FaceMatchingMode {
            return faceMatchingModeCache.getOrPut(credential.document.identifier) {
                presentmentSource.getFaceMatchingMode(
                    credential = credential,
                    requesterIdentities = effectiveRequesterIdentities
                )
            }
        }

        suspend fun DocRequestMatch.toPresentmentCredentialMatch(): PresentmentCredentialMatch {
            val docRequestInfo = docRequest.docRequestInfo
            docRequestInfo?.docResponseEncryption?.let { encParams ->
                try {
                    encParams.validateCertificateChains(atTime = atTime)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw Iso18015ResponseException("Invalid docResponseEncryption certificate chain", e)
                }
            }
            val encryptionTargetIdentities =
                docRequestInfo?.docResponseEncryption?.recipientCertificates?.map { chain ->
                    val requester = Requester(
                        requesterIdentities = listOf(
                            Iso18013RequesterIdentity(certChain = chain)
                        )
                    )
                    EncryptionTargetIdentity(
                        certChain = chain,
                        trustMetadata = presentmentSource.resolveTrust(requester)?.trustMetadata,
                    )
                } ?: emptyList()
            val additionalDisclosedClaims = if (credential is SdJwtVcCredential) {
                val requestedPaths = claims.keys.mapNotNull { requestedClaim ->
                    (requestedClaim as? MdocRequestedClaim)?.let {
                        docRequestInfo?.dataElementIdentifierMapping?.get(it.dataElementName)
                    }
                }
                credential.computeAdditionalDisclosedClaims(
                    requestedPaths = requestedPaths,
                    documentTypeRepository = presentmentSource.documentTypeRepository,
                )
            } else {
                emptyList()
            }
            return PresentmentCredentialMatch(
                credential = credential,
                claims = claims,
                source = PresentmentCredentialMatchSourceIso18013(docRequest = docRequest),
                transactionData = transactionData,
                faceMatchNeeded = faceMatchNeeded,
                chv1Requested = chv1Requested,
                encryptionRequested = docRequestInfo?.docResponseEncryption != null,
                encryptionTargetIdentities = encryptionTargetIdentities,
                additionalDisclosedClaims = additionalDisclosedClaims,
            )
        }

        // First find all matches for all DocRequests
        val docRequestResults = docRequests.map { docRequest ->
            findMatchesForDocRequest(
                docRequest = docRequest,
                presentmentSource = presentmentSource,
                keyAgreementPossible = keyAgreementPossible,
                requesterIdentities = requesterIdentities,
                getFaceMatchingMode = ::getOrComputeFaceMatchingMode,
                isTrustedIdentity = ::isTrustedIdentity,
            )
        }

        val useCases = mutableListOf<PresentmentUseCase>()

        if (deviceRequestInfo == null || deviceRequestInfo.useCases.isEmpty()) {
            // ISO/IEC 18013-5:2021 request without UseCases: require every DocRequest to be satisfied,
            // coupling any DocRequests linked by matchSameDocuments into one PresentmentUseCase.
            if (docRequests.isEmpty()) {
                throw Iso18015ResponseException("No DocRequests in request")
            }
            val adjacency = Array(docRequests.size) { mutableListOf<Int>() }
            docRequests.forEachIndexed { index, docRequest ->
                docRequest.docRequestInfo?.docResponseEncryption?.matchSameDocuments?.let { targetId ->
                    adjacency[index].add(targetId)
                    adjacency[targetId].add(index)
                }
            }
            val visited = BooleanArray(docRequests.size)
            for (start in docRequests.indices) {
                if (visited[start]) continue
                val component = mutableListOf<Int>()
                val queue = ArrayDeque<Int>()
                visited[start] = true
                queue.addLast(start)
                while (queue.isNotEmpty()) {
                    val current = queue.removeFirst()
                    component.add(current)
                    for (neighbor in adjacency[current]) {
                        if (!visited[neighbor]) {
                            visited[neighbor] = true
                            queue.addLast(neighbor)
                        }
                    }
                }
                component.sort()
                if (component.size == 1) {
                    val index = component.single()
                    val result = docRequestResults[index]
                    if (result.matches.isEmpty()) {
                        val detail = result.failureReason?.let { ": $it" } ?: ""
                        val label = if (index == 0) "first DocRequest" else "DocRequest at index $index"
                        throw Iso18015ResponseException("No matching credentials for $label$detail")
                    }
                    val solutions = result.matches.map { match ->
                        PresentmentUseCaseSolution(listOf(match.toPresentmentCredentialMatch()))
                    }
                    useCases.add(
                        PresentmentUseCase(
                            optional = false,
                            solutions = solutions,
                            allowMultiple = result.docRequest.docRequestInfo?.uniqueDocSetRequired == false
                        )
                    )
                } else {
                    var commonDocIds = docRequestResults[component.first()].matches.map {
                        it.credential.document.identifier
                    }.distinct()
                    for (id in component.drop(1)) {
                        val idDocs = docRequestResults[id].matches.map {
                            it.credential.document.identifier
                        }.toSet()
                        commonDocIds = commonDocIds.filter { it in idDocs }
                    }
                    if (commonDocIds.isEmpty()) {
                        val reasons = component.mapNotNull { docRequestResults[it].failureReason }.toMutableList()
                        if (component.all { docRequestResults[it].matches.isNotEmpty() }) {
                            reasons.add("No matching credential satisfies matchSameDocuments")
                        }
                        val detail = if (reasons.isNotEmpty()) {
                            ": ${reasons.distinct().joinToString("; ")}"
                        } else {
                            ""
                        }
                        throw Iso18015ResponseException(
                            "No matching credentials for coupled DocRequests ${component.joinToString(", ")}$detail"
                        )
                    }
                    val solutions = mutableListOf<PresentmentUseCaseSolution>()
                    for (docId in commonDocIds) {
                        val perReqMatches = component.map { id ->
                            docRequestResults[id].matches.filter { it.credential.document.identifier == docId }
                        }
                        val paths = try {
                            perReqMatches.map { it.size }.generateAllPaths()
                        } catch (e: IllegalArgumentException) {
                            throw Iso18015ResponseException(
                                "Too many credential combinations for matchSameDocuments",
                                e
                            )
                        }
                        for (path in paths) {
                            val matches = component.indices.map { idx ->
                                perReqMatches[idx][path[idx]].toPresentmentCredentialMatch()
                            }
                            solutions.add(PresentmentUseCaseSolution(matches))
                        }
                    }
                    useCases.add(
                        PresentmentUseCase(
                            optional = false,
                            solutions = solutions,
                            allowMultiple = component.any {
                                docRequests[it].docRequestInfo?.uniqueDocSetRequired == false
                            }
                        )
                    )
                }
            }
        } else {
            // Handle ISO 18013-5 Second Edition UseCases (similar to DCQL credential sets)
            for (useCase in deviceRequestInfo.useCases) {
                val solutions = mutableListOf<PresentmentUseCaseSolution>()
                var satisfied = false
                val useCaseFailureReasons = mutableListOf<String>()

                // A UseCase has multiple DocumentSets (which act as options).
                // Each DocumentSet is a list of DocRequestIDs (references to docRequests).
                useCase.documentSets.forEachIndexed { documentSetIndex, documentSet ->
                    // A DocumentSet is satisfied if ALL referenced DocRequests have at least one match.
                    val docRequestIds = documentSet.docRequestIds
                    val allRequestsSatisfied = docRequestIds.all { id ->
                        id >= 0 && id < docRequestResults.size && docRequestResults[id].matches.isNotEmpty()
                    }

                    if (allRequestsSatisfied) {
                        val paths = try {
                            docRequestIds.map { id -> docRequestResults[id].matches.size }.generateAllPaths()
                        } catch (e: IllegalArgumentException) {
                            throw Iso18015ResponseException("Too many credential combinations for UseCase", e)
                        }
                        val idToPositions = docRequestIds.withIndex().groupBy({ it.value }, { it.index })
                        val validPaths = paths.filter { path ->
                            docRequestIds.indices.all { index ->
                                val id = docRequestIds[index]
                                val targetId = docRequests[id].docRequestInfo?.docResponseEncryption?.matchSameDocuments
                                    ?: return@all true
                                val matchDocId = docRequestResults[id].matches[path[index]].credential.document.identifier
                                val targetPositions = idToPositions[targetId]
                                if (targetPositions != null) {
                                    targetPositions.all { targetPos ->
                                        docRequestResults[targetId].matches[path[targetPos]].credential.document.identifier ==
                                            matchDocId
                                    }
                                } else {
                                    val guaranteedInOtherMandatoryUseCase = deviceRequestInfo.useCases.any { other ->
                                        other !== useCase &&
                                            other.mandatory &&
                                            other.documentSets.isNotEmpty() &&
                                            other.documentSets.all { targetId in it.docRequestIds }
                                    }
                                    guaranteedInOtherMandatoryUseCase &&
                                        docRequestResults[targetId].matches.any {
                                            it.credential.document.identifier == matchDocId
                                        }
                                }
                            }
                        }
                        if (validPaths.isNotEmpty()) {
                            for (path in validPaths) {
                                val matches = path.mapIndexed { index, n ->
                                    val id = docRequestIds[index]
                                    docRequestResults[id].matches[n].toPresentmentCredentialMatch()
                                }
                                solutions.add(
                                    PresentmentUseCaseSolution(
                                        matches = matches,
                                        optionIndex = documentSetIndex,
                                    )
                                )
                            }
                            satisfied = true
                        } else {
                            useCaseFailureReasons.add("No matching document satisfies matchSameDocuments constraint")
                        }
                    }
                }

                if (!satisfied && useCase.mandatory) {
                    val reasons = useCase.documentSets
                        .flatMap { it.docRequestIds }
                        .filter { id -> id >= 0 && id < docRequestResults.size }
                        .mapNotNull { id -> docRequestResults[id].failureReason }
                        .plus(useCaseFailureReasons)
                        .distinct()
                    val detail = if (reasons.isNotEmpty()) ": ${reasons.joinToString("; ")}" else ""
                    throw Iso18015ResponseException("No credentials match required UseCase$detail")
                }

                if (solutions.isNotEmpty()) {
                    val allowMultiple = useCase.documentSets.any { documentSet ->
                        documentSet.docRequestIds.any { id ->
                            id in docRequests.indices &&
                                docRequests[id].docRequestInfo?.uniqueDocSetRequired == false
                        }
                    }
                    useCases.add(
                        PresentmentUseCase(
                            optional = !useCase.mandatory,
                            solutions = solutions,
                            purposeHints = useCase.purposeHints.map { (controllerId, purposeHintCode) ->
                                PresentmentPurposeHintIso18013(
                                    controllerId = controllerId,
                                    purposeHintCode = purposeHintCode
                                )
                            },
                            allowMultiple = allowMultiple
                        )
                    )
                }
            }
            if (useCases.isEmpty()) {
                throw Iso18015ResponseException("No credentials match any UseCase")
            }
        }

        return PresentmentData(
            useCases = useCases,
            request = PresentmentRequest.Iso18013(this),
        )
    }

    private fun DocRequest.hasTransactionData(): Boolean =
        nameSpaces.containsKey(ISO_18013_TRANSACTION_DATA_NAMESPACE) ||
            !docRequestInfo?.transactionData?.data.isNullOrEmpty()

    private suspend fun findMatchesForDocRequest(
        docRequest: DocRequest,
        presentmentSource: PresentmentSource,
        keyAgreementPossible: List<EcCurve>,
        requesterIdentities: List<RequesterIdentity>,
        getFaceMatchingMode: suspend (Credential) -> FaceMatchingMode,
        isTrustedIdentity: suspend (RequesterIdentity) -> Boolean,
    ): DocRequestResult {
        val allowKeyless = docRequest.allowsKeyless(this) &&
            docRequest.docRequestInfo?.zkRequest?.zkRequired != true &&
            docRequest.docRequestInfo?.docFormat != "mso_mdoc_zk" &&
            !docRequest.hasTransactionData()
        // Find credentials matching the requested DocType
        val candidates = mutableListOf<Credential>()
        for (documentId in presentmentSource.documentStore.listDocumentIds()) {
            val document = presentmentSource.documentStore.lookupDocument(documentId) ?: continue
            val docFormat = docRequest.docRequestInfo?.docFormat ?: "mso_mdoc"
            val certifiedCreds = document.getCertifiedCredentials()
            val credential = when (docFormat) {
                "mso_mdoc", "mso_mdoc_zk" -> {
                    certifiedCreds.find {
                        it is KeyBoundMdocCredential && it.docType == docRequest.docType
                    } ?: if (allowKeyless && docRequest.docType != "org.iso.18013.5.1.mDL") {
                        certifiedCreds.find {
                            it is KeylessMdocCredential && it.docType == docRequest.docType
                        }
                    } else {
                        null
                    }
                }
                "dc+sd-jwt" -> {
                    certifiedCreds.find {
                        it is KeyBoundSdJwtVcCredential &&
                            (it.vct == docRequest.docType || it.otherVcts.contains(docRequest.docType))
                    } ?: if (allowKeyless) {
                        certifiedCreds.find {
                            it is KeylessSdJwtVcCredential &&
                                (it.vct == docRequest.docType || it.otherVcts.contains(docRequest.docType))
                        }
                    } else {
                        null
                    }
                }
                else -> null
            }
            if (credential != null) {
                candidates.add(credential)
            }
        }

        // Zero-Knowledge Proofs (via Longfellow) currently only support ECDSA, so key agreement (MACing) cannot be used.
        // Similarly, EncryptedDocuments have EReaderKeyBytes = null in their SessionTranscript, so MACing cannot be used.
        val effectiveKeyAgreementPossible = if (
            docRequest.docRequestInfo?.zkRequest != null ||
            docRequest.docRequestInfo?.docResponseEncryption != null
        ) {
            emptyList()
        } else {
            keyAgreementPossible
        }

        val matches = mutableListOf<DocRequestMatch>()
        val failures = mutableListOf<String>()
        // Sort by displayName to ensure deterministic order
        for (cred in candidates.sortedBy { it.document.displayName }) {
            val result = findBestMatchingClaims(
                cred = cred,
                docRequest = docRequest,
                presentmentSource = presentmentSource,
                keyAgreementPossible = effectiveKeyAgreementPossible,
                requesterIdentities = requesterIdentities,
                getFaceMatchingMode = getFaceMatchingMode,
                isTrustedIdentity = isTrustedIdentity,
            )
            if (result.match != null) {
                matches.add(result.match)
            } else if (result.failureReason != null) {
                failures.add(result.failureReason)
            }
        }
        val failureReason = if (matches.isEmpty() && failures.isNotEmpty()) {
            failures.distinct().joinToString("; ")
        } else {
            null
        }
        return DocRequestResult(docRequest, matches, failureReason)
    }

    private fun remapClaim(
        cred: Credential,
        reqClaim: MdocRequestedClaim,
        docRequest: DocRequest
    ): RequestedClaim? {
        return when (cred) {
            is MdocCredential -> reqClaim
            is SdJwtVcCredential -> {
                if (reqClaim.namespaceName != "_") {
                    null
                } else {
                    val jsonReqClaimPath = docRequest.docRequestInfo?.dataElementIdentifierMapping?.get(reqClaim.dataElementName)
                    jsonReqClaimPath?.let {
                        JsonRequestedClaim(
                            vctValues = listOf(docRequest.docType),
                            claimPath = it
                        )
                    }
                }
            }
            else -> null
        }
    }

    private fun hasMatchingZkSystem(
        docRequest: DocRequest,
        presentmentSource: PresentmentSource,
        requestedClaims: List<RequestedClaim>,
    ): Boolean {
        val zkRequest = docRequest.docRequestInfo?.zkRequest ?: return false
        val zkRepo = presentmentSource.zkSystemRepository ?: return false
        return zkRequest.systemSpecs.groupBy { it.system }.any { (systemName, specsForSystem) ->
            val zkSystem = zkRepo.lookup(systemName) ?: return@any false
            zkSystem.getMatchingSystemSpec(specsForSystem, requestedClaims) != null
        }
    }

    /**
     * Checks if a credential satisfies a DocRequest, considering alternative data elements.
     * Returns the selected Credential and the map of matching claims if satisfied, along with
     * any failure reason if not.
     *
     * This logic generates all valid permutations of claims (base vs alternatives) and selects
     * the one with the highest preference (lowest score).
     */
    private suspend fun findBestMatchingClaims(
        cred: Credential,
        docRequest: DocRequest,
        presentmentSource: PresentmentSource,
        keyAgreementPossible: List<EcCurve>,
        requesterIdentities: List<RequesterIdentity>,
        getFaceMatchingMode: suspend (Credential) -> FaceMatchingMode,
        isTrustedIdentity: suspend (RequesterIdentity) -> Boolean,
    ): ClaimMatchResult {
        val readerIdentifiers = cred.document.readerIdentifiers
        if (readerIdentifiers.isNotEmpty()) {
            val trustedIdentities = getReaderIdentities(docRequest, requesterIdentities).filter {
                isTrustedIdentity(it)
            }
            if (trustedIdentities.isEmpty()) {
                return ClaimMatchResult(null, null)
            }
            val requiredReaderIdentifiers = readerIdentifiers.toSet()
            val matchFound = trustedIdentities.any { identity ->
                identity.certChain.certificates.any { cert ->
                    cert.authorityKeyIdentifier?.let { aki ->
                        requiredReaderIdentifiers.contains(aki)
                    } ?: false
                }
            }
            if (!matchFound) {
                return ClaimMatchResult(null, null)
            }
        }

        val issuerIdentifiers = docRequest.docRequestInfo?.issuerIdentifiers
        if (!issuerIdentifiers.isNullOrEmpty()) {
            val certChain = when (cred) {
                is MdocCredential -> cred.issuerCertChain
                is SdJwtVcCredential -> cred.getIssuerCertChain()
                else -> null
            }
            if (certChain == null) {
                return ClaimMatchResult(null, null)
            }
            val requiredIssuerIdentifiers = issuerIdentifiers.toSet()
            val matchFound = certChain.certificates.any { cert ->
                cert.authorityKeyIdentifier?.let { aki ->
                    requiredIssuerIdentifiers.contains(aki)
                } ?: false
            }
            if (!matchFound) {
                return ClaimMatchResult(null, null)
            }
        }

        val claimsInCredential = cred.getClaims(documentTypeRepository = presentmentSource.documentTypeRepository)

        // 1. Build Logical Requirements
        // Each requested element in 'nameSpaces' creates a requirement.
        // A requirement has a list of Options. Option 0 is the base request.
        // If 'alternativeDataElements' covers this element, it provides additional Options.
        // Per ISO/IEC 18013-5 Clause 12.4.6, an mDL reader shall not request more than two
        // age_over_NN data elements and an mDL should not return more than two age_over_NN
        // data elements; cap mDL age_over_NN requirements to MAX_MDL_AGE_OVER_ELEMENTS (2).
        val logicalRequirements = mutableListOf<List<List<MdocRequestedClaim>>>()
        var mdlAgeOverRequirementsAdded = 0

        docRequest.nameSpaces.forEach { (namespace, dataElements) ->
            dataElements.forEach { (elementName, intentToRetain) ->
                if (cred is MdocCredential &&
                    cred.docType == MDL_DOCTYPE &&
                    isMdlAgeOverElement(docRequest.docType, namespace, elementName)
                ) {
                    if (mdlAgeOverRequirementsAdded >= MAX_MDL_AGE_OVER_ELEMENTS) {
                        return@forEach
                    }
                    mdlAgeOverRequirementsAdded++
                }
                // Base Option (Index 0)
                val baseClaim = MdocRequestedClaim(
                    id = null, // ID not strictly needed for internal logic
                    docType = docRequest.docType,
                    namespaceName = namespace,
                    dataElementName = elementName,
                    intentToRetain = intentToRetain,
                    values = null
                )
                val optionsForThisField = mutableListOf(listOf(baseClaim))

                // Check for alternatives
                val alternatives = docRequest.docRequestInfo?.alternativeDataElements?.find {
                    it.requestedElement.namespace == namespace &&
                            it.requestedElement.dataElement == elementName
                }

                alternatives?.alternativeElementSets?.forEach { altSet ->
                    val altOptionClaims = altSet.map { altElement ->
                        MdocRequestedClaim(
                            id = null,
                            docType = docRequest.docType,
                            namespaceName = altElement.namespace,
                            dataElementName = altElement.dataElement,
                            intentToRetain = intentToRetain, // Inherit intent from base request
                            values = null
                        )
                    }
                    optionsForThisField.add(altOptionClaims)
                }
                logicalRequirements.add(optionsForThisField)
            }
        }


        val isVersion10 = version.mdocVersionCompareTo("1.1") < 0
        if (isVersion10) {
            val matchingClaimValues = mutableMapOf<RequestedClaim, Claim>()
            val requestedClaimsRemapped = mutableListOf<RequestedClaim>()
            val selectedTransactions = mutableListOf<TransactionData<*>>()
            val missingElements = mutableListOf<String>()
            var transactionFailureReason: String? = null
            var chv1Matched = false

            for (fieldOptions in logicalRequirements) {
                val baseClaim = fieldOptions[0][0]
                if (baseClaim.namespaceName == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                    val applicableTx = findApplicableTransaction(
                        cred = cred,
                        reqClaim = baseClaim,
                        docRequest = docRequest,
                        documentTypeRepository = presentmentSource.documentTypeRepository
                    )
                    if (applicableTx != null) {
                        selectedTransactions.add(applicableTx)
                    } else {
                        if (docRequest.docRequestInfo?.transactionData?.data?.containsKey(baseClaim.dataElementName) == true) {
                            if (transactionFailureReason == null) {
                                transactionFailureReason = "transaction ${baseClaim.dataElementName} is not applicable"
                            }
                        }
                        missingElements.add("'${baseClaim.dataElementName}' in namespace '${baseClaim.namespaceName}'")
                    }
                } else if (isChv1Claim(baseClaim)) {
                    val faceMatchingMode = getFaceMatchingMode(cred)
                    if (canSatisfyChv1(cred, presentmentSource, faceMatchingMode)) {
                        chv1Matched = true
                        requestedClaimsRemapped.add(baseClaim)
                    } else {
                        missingElements.add("'${baseClaim.dataElementName}' in namespace '${baseClaim.namespaceName}'")
                    }
                } else {
                    val remapped = remapClaim(cred, baseClaim, docRequest)
                    val foundClaim = remapped?.let { findMatchingIso18013Claim(cred, it, claimsInCredential) }
                    if (remapped != null && foundClaim != null) {
                        val resolvedKey = recordMatchedClaim(matchingClaimValues, baseClaim, foundClaim)
                        val selectClaim = if (remapped is MdocRequestedClaim) resolvedKey else remapped
                        if (selectClaim !in requestedClaimsRemapped) {
                            requestedClaimsRemapped.add(selectClaim)
                        }
                    } else {
                        missingElements.add("'${baseClaim.dataElementName}' in namespace '${baseClaim.namespaceName}'")
                    }
                }
            }

            if (transactionFailureReason != null) {
                return ClaimMatchResult(null, transactionFailureReason)
            }

            // In ISO 18013-5:2021 (v1.0), the request is satisfied if at least one requested element is present
            if ((logicalRequirements.isNotEmpty() && matchingClaimValues.isEmpty() && selectedTransactions.isEmpty() && !chv1Matched) ||
                logicalRequirements.isEmpty()) {
                val reason = if (missingElements.size == 1) {
                    "missing data element ${missingElements[0]}"
                } else {
                    "missing data elements: ${missingElements.joinToString(", ")}"
                }
                return ClaimMatchResult(null, reason)
            }

            val zkRequired = docRequest.docRequestInfo?.zkRequest?.zkRequired == true ||
                docRequest.docRequestInfo?.docFormat == "mso_mdoc_zk"
            if (zkRequired && !hasMatchingZkSystem(docRequest, presentmentSource, matchingClaimValues.keys.toList())) {
                return ClaimMatchResult(null, "no compatible ZK system for required ZK proof")
            }

            val keyBindingRequired = !(
                docRequest.allowsKeyless(this) &&
                    !zkRequired &&
                    selectedTransactions.isEmpty()
                )
            val selectedCred = presentmentSource.selectCredential(
                document = cred.document,
                requestedClaims = requestedClaimsRemapped,
                keyAgreementPossible = keyAgreementPossible,
                credential = cred,
                keyBindingRequired = keyBindingRequired,
            )
            if (selectedCred != null) {
                val faceMatchingMode = getFaceMatchingMode(selectedCred)
                val faceMatchNeeded = when (faceMatchingMode) {
                    FaceMatchingMode.NEVER -> false
                    FaceMatchingMode.ALWAYS -> true
                    FaceMatchingMode.ONLY_IF_REQUESTED -> chv1Matched
                }
                return ClaimMatchResult(
                    match = DocRequestMatch(
                        credential = selectedCred,
                        claims = matchingClaimValues,
                        docRequest = docRequest,
                        transactionData = validatedTransactions(selectedTransactions),
                        faceMatchNeeded = faceMatchNeeded,
                        chv1Requested = chv1Matched,
                    ),
                    failureReason = null
                )
            }
            return ClaimMatchResult(null, null)
        }

        // For Version 1.1+: all requested data elements (or alternatives) must be present
        // Check if all logical requirements can be satisfied by the credential
        val missingElements = mutableListOf<String>()
        var transactionFailureReason: String? = null
        for (fieldOptions in logicalRequirements) {
            val anyOptionSatisfied = fieldOptions.any { optionClaims ->
                optionClaims.all { reqClaim ->
                    isClaimSatisfied(
                        cred = cred,
                        reqClaim = reqClaim,
                        docRequest = docRequest,
                        claimsInCredential = claimsInCredential,
                        presentmentSource = presentmentSource,
                        getFaceMatchingMode = getFaceMatchingMode,
                    )
                }
            }
            if (!anyOptionSatisfied) {
                val baseClaim = fieldOptions[0][0]
                if (baseClaim.namespaceName == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                    if (transactionFailureReason == null) {
                        transactionFailureReason = "transaction ${baseClaim.dataElementName} is not applicable"
                    }
                }
                missingElements.add("'${baseClaim.dataElementName}' in namespace '${baseClaim.namespaceName}'")
            }
        }

        if (missingElements.isNotEmpty()) {
            val reason = if (transactionFailureReason != null && missingElements.size == 1) {
                transactionFailureReason
            } else if (missingElements.size == 1) {
                "missing data element ${missingElements[0]}"
            } else {
                "missing data elements: ${missingElements.joinToString(", ")}"
            }
            return ClaimMatchResult(null, reason)
        }

        // 2. Generate Permutations (Cartesian Product of Options)
        // Score = Sum of indices of chosen options. Lower is better.
        // Result is Pair<List<RequestedClaim>, Score>
        var totalPermutations = 1L
        for (fieldOptions in logicalRequirements) {
            totalPermutations *= fieldOptions.size.toLong()
            if (totalPermutations > MAX_CLAIM_PERMUTATIONS) {
                throw Iso18015ResponseException(
                    "Alternative data element combinations exceed maximum of $MAX_CLAIM_PERMUTATIONS"
                )
            }
        }

        fun generatePermutations(
            depth: Int,
            currentClaims: List<MdocRequestedClaim>,
            currentScore: Int
        ): List<Pair<List<MdocRequestedClaim>, Int>> {
            if (depth == logicalRequirements.size) {
                return listOf(currentClaims to currentScore)
            }

            val results = mutableListOf<Pair<List<MdocRequestedClaim>, Int>>()
            val fieldOptions = logicalRequirements[depth]

            fieldOptions.forEachIndexed { optionIndex, optionClaims ->
                val newScore = currentScore + optionIndex
                val newClaims = currentClaims + optionClaims
                results.addAll(generatePermutations(depth + 1, newClaims, newScore))
            }
            return results
        }

        // Generate and sort by preference
        val allPermutations = generatePermutations(0, emptyList(), 0)
            .sortedBy { it.second }

        val zkRequired = docRequest.docRequestInfo?.zkRequest?.zkRequired == true ||
            docRequest.docRequestInfo?.docFormat == "mso_mdoc_zk"
        var failedOnlyBecauseOfZk = false

        // 3. Find the first permutation that the credential satisfies
        for ((requestedClaims, _) in allPermutations) {
            val matchingClaimValues = mutableMapOf<RequestedClaim, Claim>()
            val requestedClaimsRemapped = mutableListOf<RequestedClaim>()
            val selectedTransactions = mutableListOf<TransactionData<*>>()
            var didNotMatch = false
            var chv1Matched = false
            var mdlAgeOverInPermutation = 0

            for (reqClaim in requestedClaims) {
                if (reqClaim.namespaceName == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                    val applicableTx = findApplicableTransaction(
                        cred = cred,
                        reqClaim = reqClaim,
                        docRequest = docRequest,
                        documentTypeRepository = presentmentSource.documentTypeRepository
                    )
                    if (applicableTx == null) {
                        didNotMatch = true
                        break
                    }
                    selectedTransactions.add(applicableTx)
                } else if (isChv1Claim(reqClaim)) {
                    val faceMatchingMode = getFaceMatchingMode(cred)
                    if (canSatisfyChv1(cred, presentmentSource, faceMatchingMode)) {
                        chv1Matched = true
                        requestedClaimsRemapped.add(reqClaim)
                    } else {
                        didNotMatch = true
                        break
                    }
                } else {
                    if (cred is MdocCredential &&
                        cred.docType == MDL_DOCTYPE &&
                        isMdlAgeOverElement(reqClaim.docType, reqClaim.namespaceName, reqClaim.dataElementName)
                    ) {
                        if (mdlAgeOverInPermutation >= MAX_MDL_AGE_OVER_ELEMENTS) {
                            continue
                        }
                        mdlAgeOverInPermutation++
                    }
                    val reqClaimRemapped = remapClaim(cred, reqClaim, docRequest)
                    if (reqClaimRemapped == null) {
                        didNotMatch = true
                        break
                    }

                    val foundClaim = findMatchingIso18013Claim(cred, reqClaimRemapped, claimsInCredential)
                    if (foundClaim != null) {
                        val resolvedKey = recordMatchedClaim(
                            matchingClaimValues = matchingClaimValues,
                            reqClaim = reqClaim,
                            foundClaim = foundClaim,
                        )
                        val selectClaim = if (reqClaimRemapped is MdocRequestedClaim) resolvedKey else reqClaimRemapped
                        if (selectClaim !in requestedClaimsRemapped) {
                            requestedClaimsRemapped.add(selectClaim)
                        }
                    } else {
                        didNotMatch = true
                        break
                    }
                }
            }

            if (!didNotMatch) {
                if (zkRequired && !hasMatchingZkSystem(docRequest, presentmentSource, matchingClaimValues.keys.toList())) {
                    failedOnlyBecauseOfZk = true
                    continue
                }
                // Success! Select the credential with these specific claims
                val keyBindingRequired = !(
                    docRequest.allowsKeyless(this) &&
                        !zkRequired &&
                        selectedTransactions.isEmpty()
                    )
                val selectedCred = presentmentSource.selectCredential(
                    document = cred.document,
                    requestedClaims = requestedClaimsRemapped,
                    keyAgreementPossible = keyAgreementPossible,
                    credential = cred,
                    keyBindingRequired = keyBindingRequired,
                )
                if (selectedCred != null) {
                    val faceMatchingMode = getFaceMatchingMode(selectedCred)
                    val faceMatchNeeded = when (faceMatchingMode) {
                        FaceMatchingMode.NEVER -> false
                        FaceMatchingMode.ALWAYS -> true
                        FaceMatchingMode.ONLY_IF_REQUESTED -> chv1Matched
                    }
                    return ClaimMatchResult(
                        match = DocRequestMatch(
                            credential = selectedCred,
                            claims = matchingClaimValues,
                            docRequest = docRequest,
                            transactionData = validatedTransactions(selectedTransactions),
                            faceMatchNeeded = faceMatchNeeded,
                            chv1Requested = chv1Matched,
                        ),
                        failureReason = null
                    )
                }
            }
        }

        return ClaimMatchResult(
            null,
            if (failedOnlyBecauseOfZk) "no compatible ZK system for required ZK proof" else null
        )
    }

    private suspend fun findApplicableTransaction(
        cred: Credential,
        reqClaim: MdocRequestedClaim,
        docRequest: DocRequest,
        documentTypeRepository: DocumentTypeRepository?,
    ): TransactionData<*>? {
        if (reqClaim.namespaceName != ISO_18013_TRANSACTION_DATA_NAMESPACE) {
            return null
        }
        val txData = docRequest.docRequestInfo?.transactionData ?: return null
        val serialized = txData.data[reqClaim.dataElementName] ?: return null
        val txType = documentTypeRepository?.transactionTypes?.find {
            it.iso18013RequestInfoIdentifier == reqClaim.dataElementName
        } ?: return null
        val parsed = txType.parseCbor(serialized)
        return if (parsed.isApplicable(cred)) parsed else null
    }

    private fun findMatchingIso18013Claim(
        cred: Credential,
        requestedClaim: RequestedClaim,
        claimsInCredential: List<Claim>,
    ): Claim? {
        if (cred is MdocCredential &&
            cred.docType == MDL_DOCTYPE &&
            requestedClaim is MdocRequestedClaim &&
            isMdlAgeOverElement(requestedClaim.docType, requestedClaim.namespaceName, requestedClaim.dataElementName)
        ) {
            val mdlClaims = claimsInCredential.asSequence()
                .filterIsInstance<MdocClaim>()
                .filter { it.namespaceName == MDL_NAMESPACE }
                .asIterable()
            return findNearestAgeOver(
                requestedDataElementName = requestedClaim.dataElementName,
                candidates = mdlClaims,
                getName = { it.dataElementName },
                getBooleanValue = { it.value.asBooleanOrNull() },
            )
        }
        return claimsInCredential.findMatchingClaim(requestedClaim)
    }

    private fun recordMatchedClaim(
        matchingClaimValues: MutableMap<RequestedClaim, Claim>,
        reqClaim: MdocRequestedClaim,
        foundClaim: Claim,
    ): MdocRequestedClaim {
        val resolvedKey = if (foundClaim is MdocClaim &&
            (foundClaim.namespaceName != reqClaim.namespaceName ||
                foundClaim.dataElementName != reqClaim.dataElementName)
        ) {
            reqClaim.copy(
                namespaceName = foundClaim.namespaceName,
                dataElementName = foundClaim.dataElementName,
            )
        } else {
            reqClaim
        }

        val existingEntry = matchingClaimValues.entries.find { (k, _) ->
            k is MdocRequestedClaim &&
                k.namespaceName == resolvedKey.namespaceName &&
                k.dataElementName == resolvedKey.dataElementName
        }
        if (existingEntry != null) {
            val existingKey = existingEntry.key as MdocRequestedClaim
            if (!existingKey.intentToRetain && resolvedKey.intentToRetain) {
                val upgradedKey = existingKey.copy(intentToRetain = true)
                val updatedEntries = matchingClaimValues.entries.map { (k, v) ->
                    if (k == existingKey) upgradedKey to v else k to v
                }
                matchingClaimValues.clear()
                matchingClaimValues.putAll(updatedEntries)
                return upgradedKey
            }
            return existingKey
        }
        matchingClaimValues[resolvedKey] = foundClaim
        return resolvedKey
    }

    private suspend fun isClaimSatisfied(
        cred: Credential,
        reqClaim: MdocRequestedClaim,
        docRequest: DocRequest,
        claimsInCredential: List<Claim>,
        presentmentSource: PresentmentSource,
        getFaceMatchingMode: suspend (Credential) -> FaceMatchingMode,
    ): Boolean {
        return if (reqClaim.namespaceName == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
            findApplicableTransaction(cred, reqClaim, docRequest, presentmentSource.documentTypeRepository) != null
        } else if (isChv1Claim(reqClaim)) {
            val faceMatchingMode = getFaceMatchingMode(cred)
            canSatisfyChv1(cred, presentmentSource, faceMatchingMode)
        } else {
            val remapped = remapClaim(cred, reqClaim, docRequest)
            remapped != null && findMatchingIso18013Claim(cred, remapped, claimsInCredential) != null
        }
    }

    private fun getReaderIdentities(
        docRequest: DocRequest,
        requesterIdentities: List<RequesterIdentity>
    ): List<RequesterIdentity> = buildList {
        docRequest.readerAuth?.let { coseSign1 ->
            val certChain = (coseSign1.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                ?: coseSign1.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel])?.asX509CertChain
            if (certChain != null) {
                add(Iso18013RequesterIdentity(certChain = certChain))
            }
        }
        readerAuthAll.forEach { coseSign1 ->
            val certChain = (coseSign1.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                ?: coseSign1.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel])?.asX509CertChain
            if (certChain != null) {
                add(Iso18013RequesterIdentity(certChain = certChain))
            }
        }
        addAll(requesterIdentities)
    }

    /**
     * Get the list of identities used to sign this request, one for each signature.
     *
     * NB: [RequesterIdentity.clientId] is not used for ISO 18013 protocols and is set to null.
     *
     * @return list of [RequesterIdentity] objects representing the request signatures.
     */
    fun getRequesterIdentities(): List<RequesterIdentity> {
        if (readerAuthAll.isNotEmpty()) {
            return readerAuthAll.map {
                Iso18013RequesterIdentity(
                    certChain = (it.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                        ?: it.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                    )!!.asX509CertChain
                )
            }
        }
        val identities = mutableListOf<Iso18013RequesterIdentity>()
        val seenCertChains = mutableSetOf<X509CertChain>()
        for (docRequest in docRequests) {
            docRequest.readerAuth?.let {
                val certChain = (it.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                    ?: it.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
                    )!!.asX509CertChain
                if (seenCertChains.add(certChain)) {
                    identities.add(Iso18013RequesterIdentity(certChain = certChain))
                }
            }
        }
        return identities
    }

    /**
     * Converts the credential query part of a ISO/IEC 18013-5 DeviceRequest to a DCQL query.
     *
     * @return a [JsonObject] with the DCQL query.
     */
    fun toDcql(): JsonObject = buildJsonObject {
        putJsonArray("credentials") {
            docRequests.forEachIndexed { index, docRequest ->
                addDcqlCredentialRequest(docRequest, "cred${index}", docRequest.allowsKeyless(this@DeviceRequest))
            }
        }
        if (deviceRequestInfo?.useCases?.isNotEmpty() == true) {
            putJsonArray("credential_sets") {
                deviceRequestInfo.useCases.forEach { useCase ->
                    addJsonObject {
                        put("required", useCase.mandatory)
                        putJsonArray("options") {
                            useCase.documentSets.forEach { documentSet ->
                                addJsonArray {
                                    documentSet.docRequestIds.forEach { docRequestId ->
                                        add("cred${docRequestId}")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun JsonArrayBuilder.addDcqlCredentialRequest(
    docRequest: DocRequest,
    credId: String,
    allowsKeyless: Boolean,
) {
    addJsonObject {
        put("id", credId)
        val docFormat = docRequest.docRequestInfo?.docFormat
        if (docFormat == null || docFormat == "mso_mdoc") {
            if (docRequest.docRequestInfo?.zkRequest != null) {
                put("format", "mso_mdoc_zk")
            } else {
                put("format", "mso_mdoc")
                if (allowsKeyless) {
                    put("require_cryptographic_holder_binding", false)
                }
            }
        } else if (docFormat == "dc+sd-jwt") {
            put("format", "dc+sd-jwt")
            if (allowsKeyless) {
                put("require_cryptographic_holder_binding", false)
            }
        }
        when (docFormat) {
            null, "mso_mdoc", "mso_mdoc_zk" -> {
                putJsonObject("meta") {
                    put("doctype_value", docRequest.docType)
                    if (docRequest.docRequestInfo?.zkRequest != null) {
                        putJsonArray("zk_system_type") {
                            docRequest.docRequestInfo.zkRequest.systemSpecs.forEach { spec ->
                                addJsonObject {
                                    put("system", spec.system)
                                    put("id", spec.id)
                                    spec.params.forEach { param ->
                                        put(param.key, param.value.toJson())
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "dc+sd-jwt" -> {
                putJsonObject("meta") {
                    putJsonArray("vct_values") {
                        add(docRequest.docType)
                    }
                }
            }
            else -> {
                throw IllegalStateException("No support for docFormat $docFormat")
            }
        }

        if (docRequest.docRequestInfo?.uniqueDocSetRequired == false) {
            put("multiple", true)
        }
        if (!docRequest.docRequestInfo?.issuerIdentifiers.isNullOrEmpty()) {
            putJsonArray("trusted_authorities") {
                addJsonObject {
                    put("type", "aki")
                    putJsonArray("values") {
                        docRequest.docRequestInfo.issuerIdentifiers.forEach { aki ->
                            add(aki.toBase64Url())
                        }
                    }
                }
            }
        }

        // Registry: Track unique claims to ensure every claim (base or alternative)
        // - gets a unique ID and is only listed once in the 'claims' array.
        // - Map Key: "namespace/elementName" -> Map Value: Claim ID (e.g. "claim0")
        val claimIdRegistry = mutableMapOf<String, String>()
        val claimDefinitions = mutableListOf<JsonObject>()
        var claimCounter = 0

        // Helper to register a claim if strictly new
        fun registerClaim(namespace: String, element: String, intentToRetain: Boolean): String {
            val key = "$namespace/$element"
            return claimIdRegistry.getOrPut(key) {
                val id = "claim${claimCounter++}"
                claimDefinitions.add(buildJsonObject {
                    put("id", id)
                    if (namespace == "_") {
                        val path = docRequest.docRequestInfo?.dataElementIdentifierMapping[element]
                            ?: throw IllegalStateException("No value in dataElementIdentifierMapping for $element")
                        put("path", path)
                        // TODO: what about intent_to_retain?
                    } else {
                        putJsonArray("path") {
                            add(namespace)
                            add(element)
                        }
                        put("intent_to_retain", intentToRetain)
                    }
                })
                id
            }
        }

        // Build Logical Requirements:
        // - A list where each item represents a required field.
        // - Each item contains a list of Options (ordered by preference).
        // - Each Option contains a list of Claim IDs (since an alternative can involve multiple claims).
        val logicalRequirements = mutableListOf<List<List<String>>>()

        docRequest.nameSpaces.forEach { (namespace, dataElements) ->
            if (namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                return@forEach
            }
            dataElements.forEach { (elementName, intentToRetain) ->

                // Start with Option 0: The base requested element
                val baseClaimId = registerClaim(namespace, elementName, intentToRetain)
                val optionsForThisField = mutableListOf(listOf(baseClaimId))

                // Check for alternatives
                val alternatives = docRequest.docRequestInfo?.alternativeDataElements?.find {
                    it.requestedElement.namespace == namespace &&
                            it.requestedElement.dataElement == elementName
                }

                // If alternatives exist, add them as subsequent options (Option 1, Option 2...)
                alternatives?.alternativeElementSets?.forEach { altSet ->
                    val altOptionClaimIds = altSet.mapNotNull { altElement ->
                        if (altElement.namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                            null
                        } else {
                            // Register alternative claims using the intent of the original requirement
                            registerClaim(altElement.namespace, altElement.dataElement, intentToRetain)
                        }
                    }
                    if (altOptionClaimIds.isNotEmpty()) {
                        optionsForThisField.add(altOptionClaimIds)
                    }
                }

                logicalRequirements.add(optionsForThisField)
            }
        }

        putJsonArray("claims") {
            claimDefinitions.forEach { add(it) }
        }

        // Only necessary if we actually have alternatives (options > 1 for any requirement)
        if (logicalRequirements.any { it.size > 1 }) {
            putJsonArray("claim_sets") {

                // Helper to generate Cartesian product of all options
                // Returns pairs of (List<ClaimID>, Score), where Score = sum of option indices.
                // Lower score = higher preference (closer to the original request).
                fun generatePermutations(
                    depth: Int,
                    currentClaims: List<String>,
                    currentScore: Int
                ): List<Pair<List<String>, Int>> {
                    if (depth == logicalRequirements.size) {
                        return listOf(currentClaims to currentScore)
                    }

                    val results = mutableListOf<Pair<List<String>, Int>>()
                    val fieldOptions = logicalRequirements[depth]

                    fieldOptions.forEachIndexed { optionIndex, optionClaimIds ->
                        val newScore = currentScore + optionIndex
                        val newClaims = currentClaims + optionClaimIds
                        results.addAll(generatePermutations(depth + 1, newClaims, newScore))
                    }
                    return results
                }

                // Generate and sort by score (ascending) to honor Verifier preference
                val allSets = generatePermutations(0, emptyList(), 0)
                    .sortedBy { it.second }

                allSets.forEach { (claimSet, _) ->
                    addJsonArray {
                        claimSet.forEach { add(it) }
                    }
                }
            }
        }
    }
}

/**
 * Builds a [DeviceRequest].
 *
 * @param sessionTranscript the `SessionTranscript` CBOR.
 * @param deviceRequestInfo a [DeviceRequestInfo] or `null`.
 * @param version the version to use or `null` to automatically determine which version to use.
 * @param builderAction the builder action.
 * @return a [DeviceRequest].
 */
inline fun buildDeviceRequest(
    sessionTranscript: DataItem,
    deviceRequestInfo: DeviceRequestInfo? = null,
    version: String? = null,
    builderAction: DeviceRequest.Builder.() -> Unit
): DeviceRequest {
    val builder = DeviceRequest.Builder(
        version = version,
        deviceRequestInfo = deviceRequestInfo,
        sessionTranscript = sessionTranscript
    )
    builder.builderAction()
    return builder.build()
}

/**
 * Builds a [DeviceRequest] from a [DcqlQuery].
 *
 * This performs the inverse transformation of [DeviceRequest.toDcql].
 *
 * @param sessionTranscript the `SessionTranscript` CBOR.
 * @param dcql the DCQL query to convert.
 * @param otherInfo other request info to go into [DeviceRequestInfo].
 * @param transactions transaction data to add to [DocRequestInfo].
 * @param defaultIntentToRetain the intent to retain to use when requesting transactions in ISO 18013-5 namespace.
 * @param version the version to use or `null` to automatically determine which version to use.
 * @param builderAction optional builder action to configure the request (e.g. add reader authentication).
 * @return the configured [DeviceRequest].
 * @throws IllegalArgumentException if [dcql] contains features not supported by [DeviceRequest], for
 *   example a request for credentials that aren't ISO mdocs.
 */
@Throws(IllegalArgumentException::class, CancellationException::class)
inline fun buildDeviceRequestFromDcql(
    sessionTranscript: DataItem,
    dcql: JsonObject,
    otherInfo: Map<String, DataItem> = emptyMap(),
    transactions: Map<String, TransactionsInfo> = emptyMap(),
    defaultIntentToRetain: Boolean = false,
    version: String? = null,
    builderAction: DeviceRequest.Builder.() -> Unit = {}
): DeviceRequest {
    val dcqlQuery = DcqlQuery.fromJson(dcql)
    val isVersion10 = version != null && version.mdocVersionCompareTo("1.1") < 0
    val deviceRequestInfo = if (isVersion10) null else deviceRequestCalcDeviceRequestInfo(dcqlQuery, otherInfo)
    val builder = DeviceRequest.Builder(
        sessionTranscript = sessionTranscript,
        deviceRequestInfo = deviceRequestInfo,
        version = version,
    )
    deviceRequestAddQueries(dcqlQuery, transactions, builder, defaultIntentToRetain, isVersion10)
    builder.builderAction()
    return builder.build()
}

/**
 * Builds a [DeviceRequest] from a [DcqlQuery].
 *
 * This performs the inverse transformation of [DeviceRequest.toDcql].
 *
 * @param sessionTranscript the `SessionTranscript` CBOR.
 * @param dcqlString a string with the DCQL query to convert.
 * @param otherInfo other request info to go into [DeviceRequestInfo].
 * @param transactions transaction data to add to [DocRequestInfo].
 * @param defaultIntentToRetain the intent to retain to use when requesting transactions in ISO 18013-5 namespace.
 * @param version the version to use or `null` to automatically determine which version to use.
 * @param builderAction optional builder action to configure the request (e.g. add reader authentication).
 * @return the configured [DeviceRequest].
 * @throws IllegalArgumentException if [dcqlString] contains features not supported by [DeviceRequest], for
 *   example a request for credentials that aren't ISO mdocs.
 */
@Throws(IllegalArgumentException::class, CancellationException::class)
inline fun buildDeviceRequestFromDcql(
    sessionTranscript: DataItem,
    dcqlString: String,
    otherInfo: Map<String, DataItem> = emptyMap(),
    transactions: Map<String, TransactionsInfo> = emptyMap(),
    defaultIntentToRetain: Boolean = false,
    version: String? = null,
    builderAction: DeviceRequest.Builder.() -> Unit = {}
): DeviceRequest {
    return buildDeviceRequestFromDcql(
        sessionTranscript = sessionTranscript,
        dcql = Json.decodeFromStringBounded(JsonObject.serializer(), dcqlString),
        otherInfo = otherInfo,
        transactions = transactions,
        defaultIntentToRetain = defaultIntentToRetain,
        version = version,
        builderAction = builderAction
    )
}

@PublishedApi
internal fun deviceRequestCalcDeviceRequestInfo(
    dcqlQuery: DcqlQuery,
    otherInfo: Map<String, DataItem>
): DeviceRequestInfo? {
    val useCases = dcqlQuery.credentialSetQueries.map { csq ->
        UseCase(
            mandatory = csq.required,
            documentSets = csq.options.map { option ->
                // Map the credential IDs back to indices in the docRequests list.
                // We assume the order of credentialQueries matches the docRequests order.
                // The IDs in DCQL are arbitrary strings, but our generator uses "credN".
                // We'll rely on the index in the list.
                val indices = option.credentialIds.mapNotNull { credId ->
                    dcqlQuery.credentialQueries.indexOfFirst { it.id == credId }.takeIf { it >= 0 }
                }
                DocumentSet(indices)
            },
            purposeHints = emptyMap() // DCQL doesn't currently carry purpose hints structure directly
        )
    }

    return if (useCases.isNotEmpty()) {
        DeviceRequestInfo.fromValues(
            useCases = useCases,
            otherInfo = otherInfo
        )
    } else {
        DeviceRequestInfo.fromValues(
            useCases = listOf(
                UseCase(
                    mandatory = true,
                    documentSets = listOf(
                        DocumentSet(
                            docRequestIds = dcqlQuery.credentialQueries.indices.toList().ifEmpty { listOf(0) }
                        )
                    ),
                    purposeHints = emptyMap()
                )
            ),
            otherInfo = otherInfo
        )
    }
}

@PublishedApi
internal fun deviceRequestAddQueries(
    dcqlQuery: DcqlQuery,
    transactions: Map<String, TransactionsInfo>,
    builder: DeviceRequest.Builder,
    defaultIntentToRetain: Boolean = false,
    isVersion10: Boolean = false,
) {
    for (credQuery in dcqlQuery.credentialQueries) {
        if (!(credQuery.format == "mso_mdoc" || credQuery.format == "mso_mdoc_zk" ||
                credQuery.format == "dc+sd-jwt")) {
            throw IllegalArgumentException("Credential format ${credQuery.format} is not supported")
        }
        if (isVersion10 && credQuery.format != "mso_mdoc") {
            throw IllegalArgumentException(
                "Credential format ${credQuery.format} requires DeviceRequest version 1.1 or later"
            )
        }

        val docType = when (credQuery.format) {
            "mso_mdoc", "mso_mdoc_zk" -> {
                credQuery.mdocDocType
                    ?: throw IllegalArgumentException("Missing docType in DCQL query ${credQuery.id}")
            }
            "dc+sd-jwt" -> {
                credQuery.vctValues?.get(0)
                    ?: throw IllegalArgumentException("Missing vctValues in DCQL query ${credQuery.id}")
            }
            else -> throw IllegalStateException("Unexpected format")
        }

        // Reconstruct Namespaces and Base Claims
        // In our generation logic, the "base" claim is the one used in the first claim set
        // (or just the claim itself if no sets). To be safe, we collect all claims that appear
        // in *any* claim set (or the claims list) and organize them by namespace.
        // However, strictly speaking, ISO 18013-5 structure requires a 'primary' request
        // and then alternatives. We'll pick the first claim definition for a given (ns, element)
        // as the primary.

        val nameSpaces = mutableMapOf<String, MutableMap<String, Boolean>>()
        val dataElementIdentifierMapping = mutableMapOf<String, JsonArray>()

        fun sdJwtElementId(claimPath: JsonArray): String =
            "sdjwtkb_" + claimPath.joinToString("_") {
                if (it is JsonNull) "null" else it.jsonPrimitive.content
            }

        // Identify which claims are 'base' (primary).
        // If claim_sets exists, the first set usually represents the primary preference.
        // If not, all claims are primary.
        val hasClaimSets = credQuery.claimSets.isNotEmpty()
        val primaryClaimIds = if (hasClaimSets) {
            credQuery.claimSets.first().claimIdentifiers.toSet()
        } else {
            emptySet()
        }

        credQuery.claims.forEach { requestedClaim ->
            // We include it in the main request if it's in the primary set
            // OR if there are no sets (meaning all claims are primary).
            if (!hasClaimSets || primaryClaimIds.contains(requestedClaim.id)) {
                when (requestedClaim) {
                    is MdocRequestedClaim -> {
                        val nsMap = nameSpaces.getOrPut(requestedClaim.namespaceName) { mutableMapOf() }
                        nsMap[requestedClaim.dataElementName] = requestedClaim.intentToRetain
                    }
                    is JsonRequestedClaim -> {
                        val nsMap = nameSpaces.getOrPut("_") { mutableMapOf() }
                        val elementId = sdJwtElementId(requestedClaim.claimPath)
                        nsMap[elementId] = false
                        dataElementIdentifierMapping[elementId] = requestedClaim.claimPath
                    }
                }
            }
        }

        // 2b. Reconstruct AlternativeDataElements from claim_sets
        val alternativeDataElements = mutableListOf<AlternativeDataElementSet>()

        if (credQuery.claimSets.size > 1) {
            // This is complex because DCQL flattens the structure.
            // A claim set is a list of ALL claims for the credential.
            // ISO alternatives are per-element.

            // We need to find the "diff" between the primary set (Set 0) and subsequent sets.
            // Example:
            // Set 0: [FamilyName, AgeOver18]
            // Set 1: [FamilyName, BirthDate]
            // Diff: AgeOver18 replaced by BirthDate.

            val primarySet = credQuery.claimSets[0].claimIdentifiers

            // We iterate over the primary claims to see if they are replaced in other sets.
            primarySet.forEach { primaryClaimId ->
                val primaryClaim = credQuery.claimIdToClaim[primaryClaimId]
                    ?: return@forEach

                val altSetsForThisElement = mutableListOf<List<ElementReference>>()

                // Check other sets
                for (i in 1 until credQuery.claimSets.size) {
                    val currentSetIds = credQuery.claimSets[i].claimIdentifiers

                    // If this set contains the primary claim, it's not an alternative for it.
                    if (currentSetIds.contains(primaryClaimId)) continue

                    // If it doesn't contain the primary claim, it must contain a replacement
                    // (or it's a completely different disjoint set, which ISO doesn't strictly support per-field).
                    // We identify the replacement by finding which claims in this set are NOT in the primary set.
                    // NOTE: This assumes strict 1-to-1 or 1-to-many replacement logic aligns with ISO.

                    val newClaims = currentSetIds.filter { !primarySet.contains(it) }

                    // Construct the ISO alternative element set
                    if (newClaims.isNotEmpty()) {
                        val altRefs = newClaims.mapNotNull { id ->
                            val claim = credQuery.claimIdToClaim[id]
                            when (claim) {
                                is MdocRequestedClaim -> {
                                    ElementReference(claim.namespaceName, claim.dataElementName)
                                }
                                is JsonRequestedClaim -> {
                                    val elementId = sdJwtElementId(claim.claimPath)
                                    dataElementIdentifierMapping[elementId] = claim.claimPath
                                    ElementReference("_", elementId)
                                }
                                else -> null
                            }
                        }
                        if (altRefs.isNotEmpty()) {
                            altSetsForThisElement.add(altRefs)
                        }
                    }
                }

                if (altSetsForThisElement.isNotEmpty()) {
                    val requestedElement = when (primaryClaim) {
                        is MdocRequestedClaim -> {
                            ElementReference(
                                primaryClaim.namespaceName,
                                primaryClaim.dataElementName
                            )
                        }
                        is JsonRequestedClaim -> {
                            val elementId = sdJwtElementId(primaryClaim.claimPath)
                            dataElementIdentifierMapping[elementId] = primaryClaim.claimPath
                            ElementReference("_", elementId)
                        }
                    }
                    alternativeDataElements.add(
                        AlternativeDataElementSet(
                            requestedElement = requestedElement,
                            alternativeElementSets = altSetsForThisElement
                        )
                    )
                }
            }
        }

        val zkRequest = if (credQuery.format == "mso_mdoc_zk") {
            val zkSpecs = credQuery.parseZkSystemSpecs()
            require(zkSpecs.isNotEmpty()) {
                "Missing 'zk_system_type' in meta for 'mso_mdoc_zk' credential query '${credQuery.id}'"
            }
            ZkRequest(
                systemSpecs = zkSpecs,
                zkRequired = true
            )
        } else {
            null
        }

        val docTransactions = if (isVersion10) null else transactions[credQuery.id]
        if (docTransactions != null) {
            val txElements = nameSpaces.getOrPut(ISO_18013_TRANSACTION_DATA_NAMESPACE) { mutableMapOf() }
            for (typeId in docTransactions.data.keys) {
                if (!txElements.containsKey(typeId)) {
                    txElements[typeId] = defaultIntentToRetain
                }
            }
        }
        val docRequestInfo = if (isVersion10) {
            null
        } else if (alternativeDataElements.isNotEmpty()
            || zkRequest != null || docTransactions != null || credQuery.format == "dc+sd-jwt"
            || dataElementIdentifierMapping.isNotEmpty()
            || credQuery.issuerIdentifiers.isNotEmpty()
            || credQuery.multiple
            || !credQuery.keyBindingRequired) {
            DocRequestInfo(
                uniqueDocSetRequired = if (credQuery.multiple) false else null,
                alternativeDataElements = alternativeDataElements,
                zkRequest = zkRequest,
                docFormat = if (credQuery.format == "dc+sd-jwt") "dc+sd-jwt" else null,
                dataElementIdentifierMapping = dataElementIdentifierMapping,
                transactionData = docTransactions,
                issuerIdentifiers = credQuery.issuerIdentifiers,
                nonKeyBoundSupported = if (!credQuery.keyBindingRequired && zkRequest?.zkRequired != true) {
                    true
                } else {
                    null
                },
            )
        } else {
            null
        }

        builder.addDocRequest(
            docType = docType,
            nameSpaces = nameSpaces,
            docRequestInfo = docRequestInfo
        )
    }
}