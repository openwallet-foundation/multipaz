@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.verifier

import kotlinx.coroutines.CancellationException
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import org.multipaz.asn1.OID
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DocRequest
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.ElementReference
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.EncryptedDocumentsPlaintext
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.trustmanagement.TrustResult

data class DecryptedEncryptedBlockOutcome(
    val index: Int,
    val docRequestIds: List<Int>,
    val plaintext: EncryptedDocumentsPlaintext?,
    val error: String?,
)

data class EvaluatedResponseVerification(
    val verificationError: String,
    val verificationStatus: String,
    val zkpUnverified: Boolean,
    val decryptedBlocks: List<DecryptedEncryptedBlockOutcome>,
    val issuerTrustSummary: String,
    val coreVerifyError: String? = null,
    val hasZkVerifyFailure: Boolean = false,
)

private val CUSTOM_URI_SCHEME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*$")
private val DISALLOWED_CUSTOM_URI_SCHEMES = setOf(
    "javascript",
    "data",
    "vbscript",
    "blob",
    "file",
    "http",
    "https",
    "about",
    "filesystem",
    "ws",
    "wss",
)
private val READER_ROOT_URL_REGEX = Regex("^/verifier/reader-root/[a-zA-Z0-9_-]+\\.(pem|der)$")

internal fun validateCustomUriScheme(scheme: String, defaultScheme: String): String? {
    val trimmed = scheme.trim().ifEmpty { defaultScheme }
    val clean = if (trimmed.endsWith("://")) trimmed.dropLast(3) else trimmed
    if (!CUSTOM_URI_SCHEME_REGEX.matches(clean)) return null
    if (clean.lowercase() in DISALLOWED_CUSTOM_URI_SCHEMES) return null
    return clean
}

internal fun validateAnnexAScheme(scheme: String): String? =
    validateCustomUriScheme(scheme, "mdoc")

internal fun validateOpenId4VpScheme(scheme: String): String? =
    validateCustomUriScheme(scheme, "openid4vp")

internal fun isSafeReaderRootUrl(url: String): Boolean =
    READER_ROOT_URL_REGEX.matches(url.trim())

private val defaultLongfellowZkSystem: LongfellowZkSystem by lazy {
    LongfellowZkSystem().apply { addDefaultCircuits() }
}

internal fun defaultVerifierZkSystemRepository(): ZkSystemRepository =
    ZkSystemRepository().add(defaultLongfellowZkSystem)

internal fun resolveAllowedZkSpec(
    zkDoc: ZkDocument,
    deviceRequest: DeviceRequest?,
    scopedDocRequestIds: List<Int>?,
): ZkSystemSpec? {
    if (deviceRequest == null) {
        return null
    }
    val explicitIds = zkDoc.docRequestIds
    if (explicitIds != null) {
        if (explicitIds.isEmpty()) {
            throw IllegalStateException("ZK document docRequestIds must not be empty")
        }
        if (explicitIds.distinct().size != explicitIds.size) {
            throw IllegalStateException("Duplicate docRequestIds $explicitIds in ZK document")
        }
        val scopedSet = scopedDocRequestIds?.toSet()
        val matchedSpecs = mutableListOf<ZkSystemSpec>()
        for (id in explicitIds) {
            if (scopedSet != null && id !in scopedSet) {
                throw IllegalStateException(
                    "ZK document references docRequestId #$id outside its encrypted block scope"
                )
            }
            val req = deviceRequest.docRequests.getOrNull(id)
                ?: throw IllegalStateException("ZK document references unknown DocRequest #$id")
            val reqFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
            if (reqFormat !in listOf("mso_mdoc", "mso_mdoc_zk")) {
                throw IllegalStateException(
                    "DocRequest #$id expected format '$reqFormat', got ZK mdoc"
                )
            }
            if (req.docType != zkDoc.documentData.docType) {
                throw IllegalStateException(
                    "DocRequest #$id expected docType '${req.docType}', got '${zkDoc.documentData.docType}'"
                )
            }
            val specs = req.docRequestInfo?.zkRequest?.systemSpecs.orEmpty().filter {
                it.id == zkDoc.documentData.zkSystemSpecId
            }
            if (specs.isEmpty()) {
                throw IllegalStateException(
                    "ZK system '${zkDoc.documentData.zkSystemSpecId}' was not requested in DocRequest #$id"
                )
            }
            matchedSpecs += specs
        }
        val distinctSpecs = matchedSpecs.distinctBy { Triple(it.id, it.system, it.params) }
        if (distinctSpecs.size != 1) {
            throw IllegalStateException(
                "Conflicting ZK system specs for '${zkDoc.documentData.zkSystemSpecId}' across docRequestIds $explicitIds"
            )
        }
        return distinctSpecs.single()
    }

    val candidateReqs = if (scopedDocRequestIds != null) {
        scopedDocRequestIds.mapNotNull { deviceRequest.docRequests.getOrNull(it) }
    } else {
        deviceRequest.docRequests
    }.filter { req ->
        req.docType == zkDoc.documentData.docType &&
            (req.docRequestInfo?.docFormat ?: "mso_mdoc") in listOf("mso_mdoc", "mso_mdoc_zk") &&
            req.docRequestInfo?.zkRequest?.systemSpecs?.any {
                it.id == zkDoc.documentData.zkSystemSpecId
            } == true
    }
    val distinctSpecs = candidateReqs
        .flatMap { it.docRequestInfo?.zkRequest?.systemSpecs.orEmpty() }
        .filter { it.id == zkDoc.documentData.zkSystemSpecId }
        .distinctBy { Triple(it.id, it.system, it.params) }
    if (distinctSpecs.isEmpty()) {
        throw IllegalStateException(
            "ZK system '${zkDoc.documentData.zkSystemSpecId}' was not requested in zkRequest."
        )
    }
    if (distinctSpecs.size > 1) {
        throw IllegalStateException(
            "Conflicting ZK system specs for '${zkDoc.documentData.zkSystemSpecId}' across matching DocRequests."
        )
    }
    return distinctSpecs.single()
}

internal suspend fun verifyZkDocument(
    zkDoc: ZkDocument,
    effectiveSessionTranscript: DataItem,
    requestedSpec: ZkSystemSpec?,
    zkSystemRepository: ZkSystemRepository,
    atTime: Instant,
) {
    LongfellowZkSystem.initialize()

    if (zkDoc.documentData.deviceSigned.isNotEmpty()) {
        throw ProofVerificationFailureException(
            "Longfellow ZK proofs do not support deviceSigned data elements."
        )
    }
    if ((atTime - zkDoc.documentData.timestamp).absoluteValue > 5.minutes) {
        throw ProofVerificationFailureException(
            "ZK document timestamp ${zkDoc.documentData.timestamp} is outside allowed 5m drift from $atTime"
        )
    }
    val msoX5chain = zkDoc.documentData.msoX5chain
        ?: throw IllegalStateException("Expected x5chain for the issuer")
    if (msoX5chain.certificates.isEmpty()) {
        throw IllegalStateException("ZK document msoX5chain must not be empty")
    }
    try {
        msoX5chain.validate(validateValidity = false, validateCaValidity = false)
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        throw IllegalStateException("ZK document msoX5chain validation failed", e)
    }
    val dsCert = msoX5chain.certificates.first()
    if (X509KeyUsage.DIGITAL_SIGNATURE !in dsCert.keyUsage) {
        throw IllegalStateException(
            "DS certificate in ZK document does not have digitalSignature key usage"
        )
    }
    if (zkDoc.documentData.docType == "org.iso.18013.5.1.mDL") {
        if (OID.ISO_18013_5_MDL_DS.oid !in dsCert.extendedKeyUsage) {
            throw IllegalStateException(
                "mDL DS certificate in ZK document is missing mDL DS Extended Key Usage"
            )
        }
        val mdlElements = zkDoc.documentData.issuerSigned["org.iso.18013.5.1"].orEmpty() +
            zkDoc.documentData.deviceSigned["org.iso.18013.5.1"].orEmpty()
        mdlElements["issuing_country"]?.let { countryItem ->
            val issuingCountry = (countryItem as? Tstr)?.value
                ?: throw IllegalStateException("mDL issuing_country must be a text string")
            if (dsCert.subject.countryName == null || issuingCountry != dsCert.subject.countryName) {
                throw IllegalStateException(
                    "mDL issuing_country '$issuingCountry' does not match DS certificate countryName '${dsCert.subject.countryName}'"
                )
            }
        }
        mdlElements["issuing_jurisdiction"]?.let { jurisdictionItem ->
            val issuingJurisdiction = (jurisdictionItem as? Tstr)?.value
                ?: throw IllegalStateException("mDL issuing_jurisdiction must be a text string")
            val dsState = dsCert.subject.stateOrProvinceName
            if (dsState != null && issuingJurisdiction != dsState) {
                throw IllegalStateException(
                    "mDL issuing_jurisdiction '$issuingJurisdiction' does not match DS certificate stateOrProvinceName '$dsState'"
                )
            }
        }
    }

    val zkSystemSpec = requestedSpec
        ?: zkSystemRepository.getAllZkSystemSpecs().find { it.id == zkDoc.documentData.zkSystemSpecId }
        ?: throw IllegalStateException(
            "Zk System '${zkDoc.documentData.zkSystemSpecId}' was not found."
        )
    val zkSystem = zkSystemRepository.lookup(zkSystemSpec.system)
        ?: throw IllegalStateException("Zk System '${zkSystemSpec.system}' was not found.")
    zkSystem.verifyProof(
        zkDocument = zkDoc,
        zkSystemSpec = zkSystemSpec,
        sessionTranscript = effectiveSessionTranscript,
        atTime = atTime,
        maxTimestampDrift = 5.minutes,
    )
}

internal suspend fun evaluateDeviceResponseVerification(
    devResp: DeviceResponse,
    sessionTranscript: DataItem,
    eReaderKey: AsymmetricKey?,
    deviceRequest: DeviceRequest?,
    documentTypeRepository: DocumentTypeRepository?,
    docEncryptionPrivateKeys: Map<Int, EcPrivateKey>,
    trustManager: TrustManagerInterface?,
    trustEntriesCount: Int,
    atTime: Instant = Clock.System.now(),
    zkSystemRepository: ZkSystemRepository = defaultVerifierZkSystemRepository(),
    manualBlockDecryptions: Map<Int, Pair<EcPrivateKey, EncryptionParameters>> = emptyMap(),
): EvaluatedResponseVerification {
    val errors = mutableListOf<String>()

    if (devResp.status != DeviceResponse.STATUS_OK) {
        errors += "DeviceResponse returned non-OK status (${devResp.status})"
    }

    var coreVerifyError: String? = null
    try {
        devResp.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = eReaderKey,
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository,
            atTime = atTime,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        val msg = e.message ?: e.toString()
        coreVerifyError = msg
        errors += msg
    }

    val decryptedBlocks = mutableListOf<DecryptedEncryptedBlockOutcome>()
    devResp.encryptedDocuments.forEachIndexed { idx, block ->
        val manualEntry = manualBlockDecryptions[idx]
        val matchingReqId = block.docRequestIds.firstOrNull { reqId ->
            docEncryptionPrivateKeys[reqId] != null &&
                deviceRequest?.docRequests?.getOrNull(reqId)?.docRequestInfo?.docResponseEncryption != null
        } ?: block.docRequestIds.firstOrNull { it in docEncryptionPrivateKeys }

        val privKey = manualEntry?.first ?: matchingReqId?.let { docEncryptionPrivateKeys[it] }
        val encParams = manualEntry?.second ?: matchingReqId?.let {
            deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
        }

        if (privKey == null || encParams == null) {
            val errMsg =
                "Encrypted document block #${idx + 1} could not be decrypted " +
                    "(missing recipient private key or encryption parameters)"
            decryptedBlocks += DecryptedEncryptedBlockOutcome(
                index = idx,
                docRequestIds = block.docRequestIds,
                plaintext = null,
                error = errMsg,
            )
        } else {
            decryptedBlocks += decryptAndVerifyEncryptedBlock(
                blockIndex = idx,
                block = block,
                recipientPrivateKey = privKey,
                encryptionParameters = encParams,
                sessionTranscript = sessionTranscript,
                deviceRequest = deviceRequest,
                documentTypeRepository = documentTypeRepository,
                zkSystemRepository = zkSystemRepository,
                atTime = atTime,
            )
        }
    }

    var hasZkVerifyFailure = false
    val verifiedClearZkDocs = mutableListOf<ZkDocument>()
    devResp.zkDocuments.forEachIndexed { idx, zkDoc ->
        try {
            val requestedSpec = resolveAllowedZkSpec(
                zkDoc = zkDoc,
                deviceRequest = deviceRequest,
                scopedDocRequestIds = null,
            )
            verifyZkDocument(
                zkDoc = zkDoc,
                effectiveSessionTranscript = sessionTranscript,
                requestedSpec = requestedSpec,
                zkSystemRepository = zkSystemRepository,
                atTime = atTime,
            )
            verifiedClearZkDocs += zkDoc
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            hasZkVerifyFailure = true
            errors += "ZK document #${idx + 1} verification failed: ${e.message ?: e}"
        }
    }

    return finalizeDeviceResponseEvaluation(
        devResp = devResp,
        deviceRequest = deviceRequest,
        documentTypeRepository = documentTypeRepository,
        initialErrors = errors,
        coreVerifyError = coreVerifyError,
        hasZkVerifyFailure = hasZkVerifyFailure,
        verifiedClearZkDocs = verifiedClearZkDocs,
        decryptedBlocks = decryptedBlocks,
        trustManager = trustManager,
        trustEntriesCount = trustEntriesCount,
        atTime = atTime,
    )
}

internal suspend fun reevaluateAfterManualBlockDecryption(
    devResp: DeviceResponse,
    sessionTranscript: DataItem,
    deviceRequest: DeviceRequest?,
    documentTypeRepository: DocumentTypeRepository?,
    blockIdx: Int,
    recipientPrivateKey: EcPrivateKey,
    encryptionParameters: EncryptionParameters,
    existingDecryptedBlocks: List<DecryptedEncryptedBlockOutcome>,
    coreVerifyError: String?,
    hasZkVerifyFailure: Boolean,
    trustManager: TrustManagerInterface?,
    trustEntriesCount: Int,
    atTime: Instant = Clock.System.now(),
    zkSystemRepository: ZkSystemRepository = defaultVerifierZkSystemRepository(),
): Pair<DecryptedEncryptedBlockOutcome, EvaluatedResponseVerification> {
    val block = devResp.encryptedDocuments.getOrNull(blockIdx)
        ?: throw IllegalArgumentException("Encrypted document block #$blockIdx not found")
    val newOutcome = decryptAndVerifyEncryptedBlock(
        blockIndex = blockIdx,
        block = block,
        recipientPrivateKey = recipientPrivateKey,
        encryptionParameters = encryptionParameters,
        sessionTranscript = sessionTranscript,
        deviceRequest = deviceRequest,
        documentTypeRepository = documentTypeRepository,
        zkSystemRepository = zkSystemRepository,
        atTime = atTime,
    )
    val mergedBlocks = devResp.encryptedDocuments.indices.map { idx ->
        if (idx == blockIdx) {
            newOutcome
        } else {
            existingDecryptedBlocks.firstOrNull { it.index == idx }
                ?: DecryptedEncryptedBlockOutcome(
                    index = idx,
                    docRequestIds = devResp.encryptedDocuments[idx].docRequestIds,
                    plaintext = null,
                    error = "Encrypted document block #${idx + 1} could not be decrypted " +
                        "(missing recipient private key or encryption parameters)",
                )
        }
    }
    val initialErrors = mutableListOf<String>()
    if (devResp.status != DeviceResponse.STATUS_OK) {
        initialErrors += "DeviceResponse returned non-OK status (${devResp.status})"
    }
    if (!coreVerifyError.isNullOrBlank()) {
        initialErrors += coreVerifyError
    }
    val verifiedClearZkDocs = if (hasZkVerifyFailure) {
        initialErrors += "One or more clear ZK documents failed verification"
        emptyList()
    } else {
        devResp.zkDocuments
    }
    val evaluated = finalizeDeviceResponseEvaluation(
        devResp = devResp,
        deviceRequest = deviceRequest,
        documentTypeRepository = documentTypeRepository,
        initialErrors = initialErrors,
        coreVerifyError = coreVerifyError,
        hasZkVerifyFailure = hasZkVerifyFailure,
        verifiedClearZkDocs = verifiedClearZkDocs,
        decryptedBlocks = mergedBlocks,
        trustManager = trustManager,
        trustEntriesCount = trustEntriesCount,
        atTime = atTime,
    )
    return newOutcome to evaluated
}

private suspend fun decryptAndVerifyEncryptedBlock(
    blockIndex: Int,
    block: org.multipaz.mdoc.response.EncryptedDocuments,
    recipientPrivateKey: EcPrivateKey,
    encryptionParameters: EncryptionParameters,
    sessionTranscript: DataItem,
    deviceRequest: DeviceRequest?,
    documentTypeRepository: DocumentTypeRepository?,
    zkSystemRepository: ZkSystemRepository,
    atTime: Instant,
): DecryptedEncryptedBlockOutcome = try {
    val pt = block.decrypt(
        recipientPrivateKey = AsymmetricKey.anonymous(recipientPrivateKey),
        encryptionParameters = encryptionParameters,
        sessionTranscript = sessionTranscript,
        deviceRequest = deviceRequest,
        documentTypeRepository = documentTypeRepository,
        atTime = atTime,
    )
    if (pt.zkDocuments.isNotEmpty()) {
        val encSessionTranscript = EncryptedDocuments.buildSessionTranscript(
            originalSessionTranscript = sessionTranscript,
            encryptionParameters = encryptionParameters,
        )
        pt.zkDocuments.forEachIndexed { zkIdx, zkDoc ->
            try {
                val requestedSpec = resolveAllowedZkSpec(
                    zkDoc = zkDoc,
                    deviceRequest = deviceRequest,
                    scopedDocRequestIds = block.docRequestIds,
                )
                verifyZkDocument(
                    zkDoc = zkDoc,
                    effectiveSessionTranscript = encSessionTranscript,
                    requestedSpec = requestedSpec,
                    zkSystemRepository = zkSystemRepository,
                    atTime = atTime,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                throw IllegalStateException(
                    "ZK document #${zkIdx + 1} verification failed: ${e.message ?: e}",
                    e,
                )
            }
        }
    }
    DecryptedEncryptedBlockOutcome(
        index = blockIndex,
        docRequestIds = block.docRequestIds,
        plaintext = pt,
        error = null,
    )
} catch (e: CancellationException) {
    throw e
} catch (e: Error) {
    throw e
} catch (e: Throwable) {
    DecryptedEncryptedBlockOutcome(
        index = blockIndex,
        docRequestIds = block.docRequestIds,
        plaintext = null,
        error = "Encrypted document block #${blockIndex + 1} verification failed: ${e.message ?: e}",
    )
}

private suspend fun finalizeDeviceResponseEvaluation(
    devResp: DeviceResponse,
    deviceRequest: DeviceRequest?,
    documentTypeRepository: DocumentTypeRepository?,
    initialErrors: List<String>,
    coreVerifyError: String?,
    hasZkVerifyFailure: Boolean,
    verifiedClearZkDocs: List<ZkDocument>,
    decryptedBlocks: List<DecryptedEncryptedBlockOutcome>,
    trustManager: TrustManagerInterface?,
    trustEntriesCount: Int,
    atTime: Instant,
): EvaluatedResponseVerification {
    val errors = initialErrors.toMutableList()
    for (outcome in decryptedBlocks) {
        if (outcome.error != null) {
            errors += outcome.error
        }
    }
    val clearDocs = try {
        devResp.documents
    } catch (_: Throwable) {
        emptyList()
    }
    val clearOthers = devResp.otherDocuments
    val decryptedDocs = decryptedBlocks.filter { it.error == null }.flatMap { it.plaintext?.documents ?: emptyList() }
    val decryptedOthers = decryptedBlocks.filter { it.error == null }.flatMap { it.plaintext?.otherDocuments ?: emptyList() }
    val decryptedZkDocs = decryptedBlocks.filter { it.error == null }.flatMap { it.plaintext?.zkDocuments ?: emptyList() }
    val allVerifiedMdocs = clearDocs + decryptedDocs
    val allVerifiedOthers = clearOthers + decryptedOthers
    val allVerifiedZkDocs = verifiedClearZkDocs + decryptedZkDocs
    val totalVerifiedDocs = allVerifiedMdocs.size + allVerifiedOthers.size + allVerifiedZkDocs.size

    if (totalVerifiedDocs == 0 && !hasZkVerifyFailure && decryptedBlocks.none { it.error != null }) {
        errors += "Response contains no documents"
    }
    if (devResp.documentErrors.isNotEmpty()) {
        errors += "Response reported ${devResp.documentErrors.size} document error(s)"
    }

    var hasDirectDocViolation = false
    if (deviceRequest != null && coreVerifyError == null && !hasZkVerifyFailure && devResp.status == DeviceResponse.STATUS_OK) {
        val satisfaction = checkDeviceRequestSatisfaction(
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository,
            requireDocRequestIds = devResp.version.mdocVersionCompareTo("1.1") >= 0,
            clearMdocs = clearDocs,
            clearOthers = clearOthers,
            clearZkDocs = verifiedClearZkDocs,
            decryptedBlocks = decryptedBlocks,
        )
        errors += satisfaction.errors
        hasDirectDocViolation = satisfaction.hasDirectDocViolation
    }

    val hasAnyEncSuccess = decryptedBlocks.any { it.error == null && it.plaintext != null }
    val hasAnyEncFailure = decryptedBlocks.any { it.error != null }

    val verificationStatus = when {
        errors.isEmpty() -> "verified"
        coreVerifyError == null &&
            !hasZkVerifyFailure &&
            devResp.status == DeviceResponse.STATUS_OK &&
            devResp.documentErrors.isEmpty() &&
            hasAnyEncFailure &&
            !hasDirectDocViolation &&
            (clearDocs.isNotEmpty() || clearOthers.isNotEmpty() || verifiedClearZkDocs.isNotEmpty() || hasAnyEncSuccess) -> "partial"
        else -> "failed"
    }

    val issuerTrustSummary = if (verificationStatus != "verified") {
        "Unverified"
    } else if (trustManager == null || trustEntriesCount == 0) {
        "No Trusted Issuers"
    } else {
        evaluateTrustedIssuers(
            mdocs = allVerifiedMdocs,
            others = allVerifiedOthers,
            zkDocs = allVerifiedZkDocs,
            trustManager = trustManager,
            atTime = atTime,
        )
    }

    return EvaluatedResponseVerification(
        verificationError = errors.distinct().joinToString("; "),
        verificationStatus = verificationStatus,
        zkpUnverified = false,
        decryptedBlocks = decryptedBlocks,
        issuerTrustSummary = issuerTrustSummary,
        coreVerifyError = coreVerifyError,
        hasZkVerifyFailure = hasZkVerifyFailure,
    )
}

private data class RequestSatisfactionResult(
    val errors: List<String>,
    val hasDirectDocViolation: Boolean,
)

private fun docRequestAllowsKeyless(req: DocRequest, deviceRequest: DeviceRequest): Boolean =
    deviceRequest.version.mdocVersionCompareTo("1.1") >= 0 && req.docRequestInfo?.nonKeyBoundSupported == true

private fun certChainMatchesIssuerIdentifiers(chain: X509CertChain?, req: DocRequest): Boolean {
    val reqIssuerIds = req.docRequestInfo?.issuerIdentifiers
    if (reqIssuerIds.isNullOrEmpty()) return true
    val requiredAkis = reqIssuerIds.toSet()
    return chain?.certificates?.any { cert ->
        cert.authorityKeyIdentifier?.let { ByteString(it) in requiredAkis } == true
    } == true
}

private fun sdJwtVctMatchesDocRequest(
    vct: String?,
    req: DocRequest,
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository?,
): Boolean {
    if (vct == null) return false
    if (vct == req.docType) return true
    return documentTypeRepository?.vctMatches(vct, req.docType) == true &&
        deviceRequest.docRequests.none {
            it.docRequestInfo?.docFormat == "dc+sd-jwt" && it.docType == vct
        }
}

private suspend fun checkDeviceRequestSatisfaction(
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository?,
    requireDocRequestIds: Boolean,
    clearMdocs: List<MdocDocument>,
    clearOthers: List<OtherDocument>,
    clearZkDocs: List<ZkDocument>,
    decryptedBlocks: List<DecryptedEncryptedBlockOutcome>,
): RequestSatisfactionResult {
    if (deviceRequest.docRequests.isEmpty()) {
        return RequestSatisfactionResult(errors = emptyList(), hasDirectDocViolation = false)
    }

    val errors = mutableListOf<String>()
    var hasDirectDocViolation = false
    val satisfiedIds = mutableSetOf<Int>()
    val targetedDocCount = mutableMapOf<Int, Int>()
    val legacyUniqueDocSatisfiedSets = mutableListOf<Set<Int>>()

    fun recordLegacyUniqueSatisfiedSet(docSatisfiedIds: Set<Int>) {
        if (docSatisfiedIds.isNotEmpty() &&
            docSatisfiedIds.all { id ->
                deviceRequest.docRequests.getOrNull(id)?.docRequestInfo?.uniqueDocSetRequired != false
            }
        ) {
            legacyUniqueDocSatisfiedSets += docSatisfiedIds
        }
    }

    for (doc in clearMdocs) {
        val explicitIds = doc.docRequestIds
        if (explicitIds == null && requireDocRequestIds) {
            errors += "Clear MdocDocument (${doc.docType}) is missing mandatory 'docRequestIds' for DeviceResponse v1.1+"
            hasDirectDocViolation = true
            continue
        }
        val targetIds = explicitIds ?: findLegacyMdocMatchingIds(deviceRequest, doc)
        if (targetIds.isEmpty()) {
            errors += "Clear MdocDocument (${doc.docType}) does not match any requested mso_mdoc DocRequest"
            hasDirectDocViolation = true
            continue
        }
        var docMatchedCount = 0
        val docSatisfiedIds = mutableSetOf<Int>()
        for (reqId in targetIds) {
            if (explicitIds != null || targetIds.size == 1) {
                targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
            }
            val req = deviceRequest.docRequests.getOrNull(reqId)
            if (req == null) {
                errors += "Clear MdocDocument references unknown DocRequest #$reqId"
                hasDirectDocViolation = true
                continue
            }
            val expectedFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
            if (expectedFormat != "mso_mdoc") {
                errors += "DocRequest #$reqId expected format '$expectedFormat', got mso_mdoc"
                hasDirectDocViolation = true
                continue
            }
            if (req.docType != doc.docType) {
                errors += "DocRequest #$reqId expected docType '${req.docType}', got '${doc.docType}'"
                hasDirectDocViolation = true
                continue
            }
            if (req.docRequestInfo?.zkRequest?.zkRequired == true) {
                errors += "DocRequest #$reqId required ZKP (zkRequired=true), " +
                    "which cannot be satisfied by a clear mdoc"
                hasDirectDocViolation = true
                continue
            }
            if (req.docRequestInfo?.docResponseEncryption != null) {
                errors += "DocRequest #$reqId required response encryption, " +
                    "which cannot be satisfied by an unencrypted mdoc"
                hasDirectDocViolation = true
                continue
            }
            if (doc.deviceAuth == null && !docRequestAllowsKeyless(req, deviceRequest)) {
                errors += "Keyless mdoc cannot satisfy DocRequest #$reqId (nonKeyBoundSupported is not true)"
                hasDirectDocViolation = true
                continue
            }
            if (!certChainMatchesIssuerIdentifiers(doc.issuerCertChain, req)) {
                errors += "MdocDocument certificate chain does not match DocRequest #$reqId issuerIdentifiers"
                hasDirectDocViolation = true
                continue
            }
            val missing = findMissingMdocClaims(doc, req, reqId)
            if (missing.isEmpty()) {
                if (explicitIds == null && targetIds.size > 1) {
                    targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                }
                satisfiedIds += reqId
                docMatchedCount++
                docSatisfiedIds += reqId
            } else if (explicitIds != null || targetIds.size == 1) {
                errors += "DocRequest #$reqId (${req.docType}) missing requested data elements: " +
                    missing.joinToString(", ")
                hasDirectDocViolation = true
            }
        }
        if (explicitIds == null) {
            recordLegacyUniqueSatisfiedSet(docSatisfiedIds)
        }
        if (explicitIds == null && docMatchedCount == 0 && targetIds.size > 1) {
            errors += "Clear MdocDocument (${doc.docType}) did not satisfy all requested data elements " +
                "for any matching DocRequest"
            hasDirectDocViolation = true
        }
    }

    var remainingMatchBudget = DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE
    for (other in clearOthers) {
        val parsed = parseSdJwtPresentationForMatch(other, remainingMatchBudget)?.also { (_, _, decompressedSize) ->
            remainingMatchBudget = (remainingMatchBudget - decompressedSize).coerceAtLeast(0)
        }
        val sdJwt = parsed?.first
        val sdJwtKb = parsed?.second
        val vct = sdJwt?.credentialType
        val explicitIds = other.docRequestIds
        if (explicitIds == null && requireDocRequestIds) {
            errors += "Clear OtherDocument (${other.docFormat}, vct=${vct ?: "<none>"}) is missing mandatory 'docRequestIds' for DeviceResponse v1.1+"
            hasDirectDocViolation = true
            continue
        }
        val targetIds = explicitIds ?: findLegacyOtherMatchingIds(
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository,
            vct = vct,
            sdJwt = sdJwt,
            sdJwtKb = sdJwtKb,
        )
        if (other.docFormat == "dc+sd-jwt" && sdJwt == null) {
            errors += "Clear dc+sd-jwt OtherDocument could not be decompressed/parsed within budget"
            hasDirectDocViolation = true
            continue
        }
        if (targetIds.isEmpty()) {
            errors += "Clear OtherDocument (${other.docFormat}, vct=${vct ?: "<none>"}) " +
                "does not match any requested DocRequest"
            hasDirectDocViolation = true
            continue
        }
        var docMatchedCount = 0
        val docSatisfiedIds = mutableSetOf<Int>()
        for (reqId in targetIds) {
            if (explicitIds != null || targetIds.size == 1) {
                targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
            }
            val req = deviceRequest.docRequests.getOrNull(reqId)
            if (req == null) {
                errors += "Clear OtherDocument references unknown DocRequest #$reqId"
                hasDirectDocViolation = true
                continue
            }
            if (req.docRequestInfo?.zkRequest?.zkRequired == true) {
                errors += "DocRequest #$reqId required ZKP (zkRequired=true)"
                hasDirectDocViolation = true
                continue
            }
            if (req.docRequestInfo?.docResponseEncryption != null) {
                errors += "DocRequest #$reqId required response encryption"
                hasDirectDocViolation = true
                continue
            }
            val reqFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
            if (other.docFormat != "dc+sd-jwt" || reqFormat != "dc+sd-jwt") {
                errors += "DocRequest #$reqId expected format '$reqFormat', got '${other.docFormat}'"
                hasDirectDocViolation = true
                continue
            }
            if (!sdJwtVctMatchesDocRequest(vct, req, deviceRequest, documentTypeRepository)) {
                errors += "DocRequest #$reqId expected vct '${req.docType}', got '${vct ?: "<none>"}'"
                hasDirectDocViolation = true
                continue
            }
            if (sdJwtKb == null && !docRequestAllowsKeyless(req, deviceRequest)) {
                errors += "Keyless SD-JWT VC cannot satisfy DocRequest #$reqId (nonKeyBoundSupported is not true)"
                hasDirectDocViolation = true
                continue
            }
            if (!certChainMatchesIssuerIdentifiers(sdJwt?.x5c, req)) {
                errors += "OtherDocument certificate chain does not match DocRequest #$reqId issuerIdentifiers"
                hasDirectDocViolation = true
                continue
            }
            val missing = findMissingSdJwtClaims(sdJwt!!, sdJwtKb, req, reqId, documentTypeRepository)
            if (missing.isEmpty()) {
                if (explicitIds == null && targetIds.size > 1) {
                    targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                }
                satisfiedIds += reqId
                docMatchedCount++
                docSatisfiedIds += reqId
            } else if (explicitIds != null || targetIds.size == 1) {
                errors += "DocRequest #$reqId (${req.docType}) missing requested claims: ${missing.joinToString(", ")}"
                hasDirectDocViolation = true
            }
        }
        if (explicitIds == null) {
            recordLegacyUniqueSatisfiedSet(docSatisfiedIds)
        }
        if (explicitIds == null && docMatchedCount == 0 && targetIds.size > 1) {
            errors += "Clear dc+sd-jwt OtherDocument (${vct ?: "<unknown>"}) did not satisfy all requested claims " +
                "for any matching DocRequest"
            hasDirectDocViolation = true
        }
    }

    fun evaluateZkDocsSatisfaction(
        zkDocs: List<ZkDocument>,
        isEncrypted: Boolean,
        scopedDocRequestIds: List<Int>?,
    ) {
        val label = if (isEncrypted) "Encrypted" else "Clear"
        for (zkDoc in zkDocs) {
            val explicitIds = zkDoc.docRequestIds
            if (explicitIds == null && requireDocRequestIds) {
                errors += "$label ZkDocument (${zkDoc.documentData.docType}) is missing mandatory 'docRequestIds' for DeviceResponse v1.1+"
                hasDirectDocViolation = true
                continue
            }
            val targetIds = explicitIds ?: if (scopedDocRequestIds != null) {
                scopedDocRequestIds.filter { reqId ->
                    val req = deviceRequest.docRequests.getOrNull(reqId) ?: return@filter false
                    zkDocMatchesDocRequestCandidate(zkDoc, req)
                }
            } else {
                findLegacyZkMatchingIds(deviceRequest, zkDoc)
            }
            if (targetIds.isEmpty()) {
                errors += "$label ZkDocument (${zkDoc.documentData.docType}) does not match any requested ZK DocRequest"
                hasDirectDocViolation = true
                continue
            }
            var docMatchedCount = 0
            val docSatisfiedIds = mutableSetOf<Int>()
            for (reqId in targetIds) {
                if (explicitIds != null || targetIds.size == 1) {
                    targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                }
                val req = deviceRequest.docRequests.getOrNull(reqId)
                if (req == null) {
                    errors += "$label ZkDocument references unknown DocRequest #$reqId"
                    hasDirectDocViolation = true
                    continue
                }
                val expectedFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
                if (expectedFormat !in listOf("mso_mdoc", "mso_mdoc_zk")) {
                    errors += "DocRequest #$reqId expected format '$expectedFormat', got ZK mdoc"
                    hasDirectDocViolation = true
                    continue
                }
                if (req.docType != zkDoc.documentData.docType) {
                    errors += "DocRequest #$reqId expected docType '${req.docType}', got '${zkDoc.documentData.docType}'"
                    hasDirectDocViolation = true
                    continue
                }
                val zkSpecs = req.docRequestInfo?.zkRequest?.systemSpecs
                if (zkSpecs == null || zkSpecs.none { it.id == zkDoc.documentData.zkSystemSpecId }) {
                    errors += "DocRequest #$reqId does not allow ZK system spec '${zkDoc.documentData.zkSystemSpecId}'"
                    hasDirectDocViolation = true
                    continue
                }
                if (!isEncrypted && req.docRequestInfo?.docResponseEncryption != null) {
                    errors += "DocRequest #$reqId required response encryption, " +
                        "which cannot be satisfied by an unencrypted ZkDocument"
                    hasDirectDocViolation = true
                    continue
                }
                val hasTxData = req.docRequestInfo?.transactionData?.data?.isNotEmpty() == true ||
                    req.nameSpaces[ISO_18013_TRANSACTION_DATA_NAMESPACE]?.isNotEmpty() == true
                if (hasTxData && req.docRequestInfo?.alternativeDataElements.isNullOrEmpty()) {
                    errors += "DocRequest #$reqId requested transaction data, which is not supported with ZkDocument"
                    hasDirectDocViolation = true
                    continue
                }
                if (!certChainMatchesIssuerIdentifiers(zkDoc.documentData.msoX5chain, req)) {
                    errors += "ZkDocument certificate chain does not match DocRequest #$reqId issuerIdentifiers"
                    hasDirectDocViolation = true
                    continue
                }
                val missing = findMissingZkClaims(zkDoc, req)
                if (missing.isEmpty()) {
                    if (explicitIds == null && targetIds.size > 1) {
                        targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                    }
                    satisfiedIds += reqId
                    docMatchedCount++
                    docSatisfiedIds += reqId
                } else if (explicitIds != null || targetIds.size == 1) {
                    errors += "DocRequest #$reqId (${req.docType}) missing requested data elements: " +
                        missing.joinToString(", ")
                    hasDirectDocViolation = true
                }
            }
            if (explicitIds == null) {
                recordLegacyUniqueSatisfiedSet(docSatisfiedIds)
            }
            if (explicitIds == null && docMatchedCount == 0 && targetIds.size > 1) {
                errors += "$label ZkDocument (${zkDoc.documentData.docType}) did not satisfy all requested data elements " +
                    "for any matching DocRequest"
                hasDirectDocViolation = true
            }
        }
    }

    evaluateZkDocsSatisfaction(
        zkDocs = clearZkDocs,
        isEncrypted = false,
        scopedDocRequestIds = null,
    )

    for (block in decryptedBlocks) {
        val pt = block.plaintext ?: continue
        if (block.error != null) continue
        evaluateZkDocsSatisfaction(
            zkDocs = pt.zkDocuments,
            isEncrypted = true,
            scopedDocRequestIds = block.docRequestIds,
        )
        for (doc in pt.documents) {
            val explicitIds = doc.docRequestIds
            if (explicitIds == null && requireDocRequestIds) {
                errors += "Encrypted MdocDocument (${doc.docType}) is missing mandatory 'docRequestIds' for DeviceResponse v1.1+"
                hasDirectDocViolation = true
                continue
            }
            val ids = explicitIds ?: block.docRequestIds.filter { reqId ->
                val req = deviceRequest.docRequests.getOrNull(reqId) ?: return@filter false
                req.docType == doc.docType &&
                    (req.docRequestInfo?.docFormat ?: "mso_mdoc") == "mso_mdoc" &&
                    (doc.deviceAuth != null || docRequestAllowsKeyless(req, deviceRequest)) &&
                    certChainMatchesIssuerIdentifiers(doc.issuerCertChain, req)
            }
            if (ids.isEmpty()) {
                errors += "Encrypted MdocDocument (${doc.docType}) does not match any target mso_mdoc DocRequest"
                hasDirectDocViolation = true
                continue
            }
            var docMatchedCount = 0
            val docSatisfiedIds = mutableSetOf<Int>()
            for (reqId in ids) {
                if (explicitIds != null || ids.size == 1) {
                    targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                }
                val req = deviceRequest.docRequests.getOrNull(reqId)
                if (req == null) {
                    errors += "Encrypted MdocDocument references unknown DocRequest #$reqId"
                    hasDirectDocViolation = true
                    continue
                }
                val expectedFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
                if (expectedFormat != "mso_mdoc") {
                    errors += "DocRequest #$reqId expected format '$expectedFormat', got mso_mdoc"
                    hasDirectDocViolation = true
                    continue
                }
                if (req.docType != doc.docType) {
                    errors += "DocRequest #$reqId expected docType '${req.docType}', got '${doc.docType}'"
                    hasDirectDocViolation = true
                    continue
                }
                if (req.docRequestInfo?.zkRequest?.zkRequired == true) {
                    errors += "DocRequest #$reqId required ZKP (zkRequired=true)"
                    hasDirectDocViolation = true
                    continue
                }
                if (doc.deviceAuth == null && !docRequestAllowsKeyless(req, deviceRequest)) {
                    errors += "Keyless mdoc cannot satisfy DocRequest #$reqId (nonKeyBoundSupported is not true)"
                    hasDirectDocViolation = true
                    continue
                }
                if (!certChainMatchesIssuerIdentifiers(doc.issuerCertChain, req)) {
                    errors += "MdocDocument certificate chain does not match DocRequest #$reqId issuerIdentifiers"
                    hasDirectDocViolation = true
                    continue
                }
                val missing = findMissingMdocClaims(doc, req, reqId)
                if (missing.isEmpty()) {
                    if (explicitIds == null && ids.size > 1) {
                        targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                    }
                    satisfiedIds += reqId
                    docMatchedCount++
                    docSatisfiedIds += reqId
                } else if (explicitIds != null || ids.size == 1) {
                    errors += "DocRequest #$reqId (${req.docType}) missing requested data elements: " +
                        missing.joinToString(", ")
                    hasDirectDocViolation = true
                }
            }
            if (explicitIds == null) {
                recordLegacyUniqueSatisfiedSet(docSatisfiedIds)
            }
            if (explicitIds == null && docMatchedCount == 0 && ids.size > 1) {
                errors += "Encrypted MdocDocument (${doc.docType}) did not satisfy all requested data elements " +
                    "for any matching DocRequest"
                hasDirectDocViolation = true
            }
        }
        for (other in pt.otherDocuments) {
            val parsed = parseSdJwtPresentationForMatch(other, remainingMatchBudget)?.also { (_, _, decompressedSize) ->
                remainingMatchBudget = (remainingMatchBudget - decompressedSize).coerceAtLeast(0)
            }
            val sdJwt = parsed?.first
            val sdJwtKb = parsed?.second
            val vct = sdJwt?.credentialType
            if (other.docFormat == "dc+sd-jwt" && sdJwt == null) {
                errors += "Encrypted dc+sd-jwt OtherDocument could not be decompressed/parsed within budget"
                hasDirectDocViolation = true
                continue
            }
            val explicitIds = other.docRequestIds
            if (explicitIds == null && requireDocRequestIds) {
                errors += "Encrypted OtherDocument (${other.docFormat}, vct=${vct ?: "<none>"}) is missing mandatory 'docRequestIds' for DeviceResponse v1.1+"
                hasDirectDocViolation = true
                continue
            }
            val ids = explicitIds ?: block.docRequestIds.filter { reqId ->
                val req = deviceRequest.docRequests.getOrNull(reqId) ?: return@filter false
                other.docFormat == "dc+sd-jwt" &&
                    req.docRequestInfo?.docFormat == "dc+sd-jwt" &&
                    sdJwtVctMatchesDocRequest(vct, req, deviceRequest, documentTypeRepository) &&
                    (sdJwtKb != null || docRequestAllowsKeyless(req, deviceRequest)) &&
                    certChainMatchesIssuerIdentifiers(sdJwt?.x5c, req)
            }
            if (ids.isEmpty()) {
                errors += "Encrypted OtherDocument (${other.docFormat}, vct=${vct ?: "<none>"}) " +
                    "does not match any target dc+sd-jwt DocRequest"
                hasDirectDocViolation = true
                continue
            }
            var docMatchedCount = 0
            val docSatisfiedIds = mutableSetOf<Int>()
            for (reqId in ids) {
                if (explicitIds != null || ids.size == 1) {
                    targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                }
                val req = deviceRequest.docRequests.getOrNull(reqId)
                if (req == null) {
                    errors += "Encrypted OtherDocument references unknown DocRequest #$reqId"
                    hasDirectDocViolation = true
                    continue
                }
                if (req.docRequestInfo?.zkRequest?.zkRequired == true) {
                    errors += "DocRequest #$reqId required ZKP (zkRequired=true)"
                    hasDirectDocViolation = true
                    continue
                }
                val reqFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
                if (other.docFormat != "dc+sd-jwt" || reqFormat != "dc+sd-jwt") {
                    errors += "DocRequest #$reqId expected format '$reqFormat', got '${other.docFormat}'"
                    hasDirectDocViolation = true
                    continue
                }
                if (!sdJwtVctMatchesDocRequest(vct, req, deviceRequest, documentTypeRepository)) {
                    errors += "DocRequest #$reqId expected vct '${req.docType}', got '${vct ?: "<none>"}'"
                    hasDirectDocViolation = true
                    continue
                }
                if (sdJwtKb == null && !docRequestAllowsKeyless(req, deviceRequest)) {
                    errors += "Keyless SD-JWT VC cannot satisfy DocRequest #$reqId (nonKeyBoundSupported is not true)"
                    hasDirectDocViolation = true
                    continue
                }
                if (!certChainMatchesIssuerIdentifiers(sdJwt?.x5c, req)) {
                    errors += "OtherDocument certificate chain does not match DocRequest #$reqId issuerIdentifiers"
                    hasDirectDocViolation = true
                    continue
                }
                val missing = findMissingSdJwtClaims(sdJwt!!, sdJwtKb, req, reqId, documentTypeRepository)
                if (missing.isEmpty()) {
                    if (explicitIds == null && ids.size > 1) {
                        targetedDocCount[reqId] = (targetedDocCount[reqId] ?: 0) + 1
                    }
                    satisfiedIds += reqId
                    docMatchedCount++
                    docSatisfiedIds += reqId
                } else if (explicitIds != null || ids.size == 1) {
                    errors += "DocRequest #$reqId (${req.docType}) missing requested claims: " +
                        missing.joinToString(", ")
                    hasDirectDocViolation = true
                }
            }
            if (explicitIds == null) {
                recordLegacyUniqueSatisfiedSet(docSatisfiedIds)
            }
            if (explicitIds == null && docMatchedCount == 0 && ids.size > 1) {
                errors += "Encrypted dc+sd-jwt OtherDocument (${vct ?: "<unknown>"}) " +
                    "did not satisfy all requested claims for any matching DocRequest"
                hasDirectDocViolation = true
            }
        }
    }

    deviceRequest.docRequests.forEachIndexed { reqId, req ->
        val count = targetedDocCount[reqId] ?: 0
        if (count > 1 && req.docRequestInfo?.uniqueDocSetRequired != false) {
            errors += "DocRequest #$reqId (${req.docType}) received $count documents " +
                "(multiple documents are only permitted when uniqueDocSetRequired=false)"
            hasDirectDocViolation = true
        }
    }
    val uniqueUnion = legacyUniqueDocSatisfiedSets.flatten().toSet()
    val uniqueCheckSets = if (uniqueUnion.isNotEmpty()) {
        legacyUniqueDocSatisfiedSets.distinct() + listOf(uniqueUnion)
    } else {
        emptyList()
    }
    for (uniqueSet in uniqueCheckSets) {
        val matchingCount = legacyUniqueDocSatisfiedSets.count { it.all(uniqueSet::contains) }
        if (matchingCount > uniqueSet.size) {
            errors += "Received $matchingCount legacy documents matching uniqueDocSetRequired requests " +
                "${uniqueSet.sorted()} (expected at most ${uniqueSet.size})"
            hasDirectDocViolation = true
        }
    }

    val failedEncBlocks = decryptedBlocks.filter { it.error != null }
    val hasOpaqueFailedEncBlock = failedEncBlocks.any { it.docRequestIds.isEmpty() }
    val failedEncReqIds = failedEncBlocks.flatMap { it.docRequestIds }.toSet()
    fun mayBeInFailedEncryptedBlock(reqId: Int): Boolean =
        hasOpaqueFailedEncBlock || reqId in failedEncReqIds

    val useCases = deviceRequest.deviceRequestInfo?.useCases.orEmpty()
    if (useCases.isNotEmpty()) {
        var anyUseCaseMatched = false
        useCases.forEachIndexed { ucIdx, uc ->
            val matchedSet = uc.documentSets.any { ds ->
                ds.docRequestIds.isNotEmpty() && ds.docRequestIds.all { it in satisfiedIds }
            }
            if (matchedSet) {
                anyUseCaseMatched = true
            } else if (uc.mandatory) {
                errors += "Response did not satisfy mandatory UseCase #${ucIdx + 1}"
                val explainableByEnc = uc.documentSets.any { ds ->
                    ds.docRequestIds.isNotEmpty() && ds.docRequestIds.all { it in satisfiedIds || mayBeInFailedEncryptedBlock(it) }
                }
                if (!explainableByEnc) {
                    hasDirectDocViolation = true
                }
            }
        }
        if (!anyUseCaseMatched) {
            errors += "Response did not satisfy any requested UseCase"
            val anyExplainableByEnc = useCases.any { uc ->
                uc.documentSets.any { ds ->
                    ds.docRequestIds.isNotEmpty() && ds.docRequestIds.all { it in satisfiedIds || mayBeInFailedEncryptedBlock(it) }
                }
            }
            if (!anyExplainableByEnc) {
                hasDirectDocViolation = true
            }
        }
    } else {
        deviceRequest.docRequests.forEachIndexed { idx, req ->
            if (idx !in satisfiedIds) {
                errors += "Response did not satisfy DocRequest #$idx (${req.docType})"
                if (!mayBeInFailedEncryptedBlock(idx)) {
                    hasDirectDocViolation = true
                }
            }
        }
    }

    return RequestSatisfactionResult(
        errors = errors,
        hasDirectDocViolation = hasDirectDocViolation,
    )
}

private fun zkDocMatchesDocRequestCandidate(zkDoc: ZkDocument, req: DocRequest): Boolean =
    req.docType == zkDoc.documentData.docType &&
        (req.docRequestInfo?.docFormat ?: "mso_mdoc") in listOf("mso_mdoc", "mso_mdoc_zk") &&
        req.docRequestInfo?.zkRequest?.systemSpecs?.any { it.id == zkDoc.documentData.zkSystemSpecId } == true &&
        certChainMatchesIssuerIdentifiers(zkDoc.documentData.msoX5chain, req)

private fun findLegacyZkMatchingIds(deviceRequest: DeviceRequest, zkDoc: ZkDocument): List<Int> =
    deviceRequest.docRequests.indices.filter { idx ->
        zkDocMatchesDocRequestCandidate(zkDoc, deviceRequest.docRequests[idx])
    }

private fun findLegacyMdocMatchingIds(deviceRequest: DeviceRequest, doc: MdocDocument): List<Int> =
    deviceRequest.docRequests.indices.filter { idx ->
        val req = deviceRequest.docRequests[idx]
        req.docType == doc.docType &&
            (req.docRequestInfo?.docFormat ?: "mso_mdoc") == "mso_mdoc" &&
            (doc.deviceAuth != null || docRequestAllowsKeyless(req, deviceRequest)) &&
            certChainMatchesIssuerIdentifiers(doc.issuerCertChain, req)
    }

private fun findLegacyOtherMatchingIds(
    deviceRequest: DeviceRequest,
    documentTypeRepository: DocumentTypeRepository?,
    vct: String?,
    sdJwt: SdJwt?,
    sdJwtKb: SdJwtKb?,
): List<Int> {
    if (vct == null) return emptyList()
    return deviceRequest.docRequests.indices.filter { idx ->
        val req = deviceRequest.docRequests[idx]
        req.docRequestInfo?.docFormat == "dc+sd-jwt" &&
            sdJwtVctMatchesDocRequest(vct, req, deviceRequest, documentTypeRepository) &&
            (sdJwtKb != null || docRequestAllowsKeyless(req, deviceRequest)) &&
            certChainMatchesIssuerIdentifiers(sdJwt?.x5c, req)
    }
}

private fun mdocHasElement(doc: MdocDocument, ns: String, elemId: String, reqId: Int): Boolean {
    return when {
        ns == ISO_18013_TRANSACTION_DATA_NAMESPACE -> {
            val txItem = doc.deviceNamespaces.data[ns]?.get(elemId) ?: return false
            (txItem.getOrNull("docRequestId") as? Uint)?.value == reqId.toULong()
        }
        ns == ISO_23220_5_CHV_1_NAMESPACE && elemId == ISO_23220_5_CHV_1_DATA_ELEMENT ->
            doc.deviceNamespaces.data[ns]?.get(elemId) == Simple.TRUE
        else ->
            doc.issuerNamespaces.data[ns]?.containsKey(elemId) == true
    }
}

private fun findMissingClaims(
    req: DocRequest,
    errorsByNs: Map<String, Map<String, Int>> = emptyMap(),
    hasElement: (ns: String, elemId: String) -> Boolean,
): List<String> {
    val missing = mutableListOf<String>()
    val altSets = req.docRequestInfo?.alternativeDataElements.orEmpty()
    for ((ns, elements) in req.nameSpaces) {
        val errorsInNs = errorsByNs[ns]
        for (elemId in elements.keys) {
            val presentDirect = hasElement(ns, elemId)
            val altSatisfied = altSets
                .filter { it.requestedElement == ElementReference(ns, elemId) }
                .any { altSpec ->
                    altSpec.alternativeElementSets.any { set ->
                        set.isNotEmpty() && set.all { ref ->
                            hasElement(ref.namespace, ref.dataElement)
                        }
                    }
                }
            if (!presentDirect && !altSatisfied) {
                val errorCode = errorsInNs?.get(elemId)
                missing += if (errorCode != null) "$ns:$elemId (error $errorCode)" else "$ns:$elemId"
            }
        }
    }
    return missing
}

private fun findMissingMdocClaims(doc: MdocDocument, req: DocRequest, reqId: Int): List<String> =
    findMissingClaims(req = req, errorsByNs = doc.errors) { ns, elemId ->
        mdocHasElement(doc, ns, elemId, reqId)
    }

private fun zkHasElement(zkDoc: ZkDocument, ns: String, elemId: String): Boolean {
    if (ns == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
        return false
    }
    if (ns == ISO_23220_5_CHV_1_NAMESPACE && elemId == ISO_23220_5_CHV_1_DATA_ELEMENT) {
        return false
    }
    return zkDoc.documentData.issuerSigned[ns]?.containsKey(elemId) == true
}

private fun findMissingZkClaims(zkDoc: ZkDocument, req: DocRequest): List<String> =
    findMissingClaims(req = req) { ns, elemId ->
        zkHasElement(zkDoc, ns, elemId)
    }

private fun jsonPathMatches(current: JsonElement?, path: List<JsonElement>, index: Int): Boolean {
    if (index >= path.size) {
        return current != null && current !is JsonNull
    }
    val seg = path[index]
    return when {
        seg is JsonNull -> {
            current is JsonArray && current.any { jsonPathMatches(it, path, index + 1) }
        }
        seg is JsonPrimitive && seg.isString -> {
            current is JsonObject &&
                current.containsKey(seg.content) &&
                jsonPathMatches(current[seg.content], path, index + 1)
        }
        seg is JsonPrimitive && seg.intOrNull != null -> {
            val idx = seg.intOrNull!!
            current is JsonArray && idx in current.indices && jsonPathMatches(current[idx], path, index + 1)
        }
        else -> false
    }
}

private fun sdJwtHasElement(
    disclosedClaims: JsonObject,
    sdJwtKb: SdJwtKb?,
    req: DocRequest,
    reqId: Int,
    documentTypeRepository: DocumentTypeRepository?,
    ns: String,
    elemId: String,
): Boolean {
    if (ns == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
        val body = sdJwtKb?.jwtBody ?: return false
        val claimName = documentTypeRepository?.getTransactionTypeByIdentifier(elemId)?.kbJwtResponseClaimName ?: elemId
        val txResponse = body[claimName] as? JsonObject ?: return false
        val prim = txResponse["doc_request_id"] as? JsonPrimitive ?: return false
        return !prim.isString && prim.intOrNull == reqId
    }
    val mappedPath = req.docRequestInfo?.dataElementIdentifierMapping?.get(elemId)?.toList()
    if (mappedPath != null) {
        return jsonPathMatches(disclosedClaims, mappedPath, 0)
    }
    return jsonPathMatches(disclosedClaims, listOf(JsonPrimitive(elemId)), 0) ||
        (ns != "_" && jsonPathMatches(disclosedClaims, listOf(JsonPrimitive(ns), JsonPrimitive(elemId)), 0))
}

private suspend fun findMissingSdJwtClaims(
    sdJwt: SdJwt,
    sdJwtKb: SdJwtKb?,
    req: DocRequest,
    reqId: Int,
    documentTypeRepository: DocumentTypeRepository?,
): List<String> {
    val disclosedClaims = sdJwt.parseUnverifiedClaims()
    val missing = mutableListOf<String>()
    val altSets = req.docRequestInfo?.alternativeDataElements.orEmpty()
    for ((ns, elements) in req.nameSpaces) {
        for (elemId in elements.keys) {
            val presentDirect = sdJwtHasElement(disclosedClaims, sdJwtKb, req, reqId, documentTypeRepository, ns, elemId)
            val altSatisfied = altSets
                .filter { it.requestedElement == ElementReference(ns, elemId) }
                .any { altSpec ->
                    altSpec.alternativeElementSets.any { set ->
                        set.isNotEmpty() && set.all { ref ->
                            sdJwtHasElement(
                                disclosedClaims,
                                sdJwtKb,
                                req,
                                reqId,
                                documentTypeRepository,
                                ref.namespace,
                                ref.dataElement,
                            )
                        }
                    }
                }
            if (!presentDirect && !altSatisfied) {
                missing += "$ns:$elemId"
            }
        }
    }
    return missing
}

private suspend fun parseSdJwtPresentationForMatch(
    other: OtherDocument,
    maxDecompressedSize: Int,
): Triple<SdJwt, SdJwtKb?, Int>? {
    if (other.docFormat != "dc+sd-jwt" || maxDecompressedSize <= 0) return null
    return try {
        val raw = other.decompressData(maxSize = maxDecompressedSize)
        val str = raw.decodeToString()
        val (sdJwt, sdJwtKb) = if (str.endsWith("~")) {
            SdJwt.fromCompactSerialization(str) to null
        } else {
            val kb = SdJwtKb.fromCompactSerialization(str)
            kb.sdJwt to kb
        }
        Triple(sdJwt, sdJwtKb, raw.size)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
        null
    }
}

private suspend fun evaluateTrustedIssuers(
    mdocs: List<MdocDocument>,
    others: List<OtherDocument>,
    zkDocs: List<ZkDocument>,
    trustManager: TrustManagerInterface,
    atTime: Instant,
): String {
    var trustedNonTest = 0
    var trustedTestOnly = 0
    var untrusted = 0
    var remainingOtherBudget = DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE

    fun recordOutcome(result: TrustResult?) {
        if (result?.isTrusted == true) {
            if (result.trustPoints.any { it.metadata.testOnly }) {
                trustedTestOnly++
            } else {
                trustedNonTest++
            }
        } else {
            untrusted++
        }
    }

    for (doc in mdocs) {
        val result = try {
            trustManager.verify(
                chain = doc.issuerCertChain.certificates,
                atTime = atTime,
                docType = doc.docType,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            null
        }
        recordOutcome(result)
    }

    for (zkDoc in zkDocs) {
        val chain = zkDoc.documentData.msoX5chain
        val result = if (chain == null || chain.certificates.isEmpty()) {
            null
        } else {
            try {
                trustManager.verify(
                    chain = chain.certificates,
                    atTime = atTime,
                    docType = zkDoc.documentData.docType,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                null
            }
        }
        recordOutcome(result)
    }

    for (other in others) {
        if (other.docFormat != "dc+sd-jwt" || remainingOtherBudget <= 0) {
            untrusted++
            continue
        }
        val result = try {
            val raw = other.decompressData(maxSize = remainingOtherBudget)
            remainingOtherBudget -= raw.size
            val str = raw.decodeToString()
            val sdJwt = if (str.endsWith("~")) {
                SdJwt.fromCompactSerialization(str)
            } else {
                SdJwtKb.fromCompactSerialization(str).sdJwt
            }
            val chain = sdJwt.x5c
            if (chain == null || chain.certificates.isEmpty()) {
                null
            } else {
                trustManager.verify(
                    chain = chain.certificates,
                    atTime = atTime,
                    docType = sdJwt.credentialType,
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            null
        }
        recordOutcome(result)
    }

    val total = trustedNonTest + trustedTestOnly + untrusted
    val totalTrusted = trustedNonTest + trustedTestOnly
    return when {
        total == 0 -> ""
        trustedNonTest == total -> "Issuer Trusted"
        totalTrusted == total && trustedTestOnly > 0 -> "Test Issuer"
        totalTrusted == 0 -> "Issuer Untrusted"
        else -> "Partial Trust ($totalTrusted/$total)"
    }
}
