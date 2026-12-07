@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.verifier

import kotlinx.coroutines.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Uint
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DocRequest
import org.multipaz.mdoc.request.ElementReference
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocumentsPlaintext
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.trustmanagement.TrustManagerInterface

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
)

private val ANNEX_A_SCHEME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*$")
private val DISALLOWED_ANNEX_A_SCHEMES = setOf(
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

internal fun validateAnnexAScheme(scheme: String): String? {
    val trimmed = scheme.trim().ifEmpty { "mdoc" }
    val clean = if (trimmed.endsWith("://")) trimmed.dropLast(3) else trimmed
    if (!ANNEX_A_SCHEME_REGEX.matches(clean)) return null
    if (clean.lowercase() in DISALLOWED_ANNEX_A_SCHEMES) return null
    return clean
}

internal fun isSafeReaderRootUrl(url: String): Boolean =
    READER_ROOT_URL_REGEX.matches(url.trim())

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
        val matchingReqId = block.docRequestIds.firstOrNull { reqId ->
            docEncryptionPrivateKeys[reqId] != null &&
                deviceRequest?.docRequests?.getOrNull(reqId)?.docRequestInfo?.docResponseEncryption != null
        } ?: block.docRequestIds.firstOrNull { it in docEncryptionPrivateKeys }

        val privKey = matchingReqId?.let { docEncryptionPrivateKeys[it] }
        val encParams = matchingReqId?.let {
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
            errors += errMsg
        } else {
            try {
                val pt = block.decrypt(
                    recipientPrivateKey = AsymmetricKey.anonymous(privKey),
                    encryptionParameters = encParams,
                    sessionTranscript = sessionTranscript,
                    deviceRequest = deviceRequest,
                    documentTypeRepository = documentTypeRepository,
                    atTime = atTime,
                )
                decryptedBlocks += DecryptedEncryptedBlockOutcome(
                    index = idx,
                    docRequestIds = block.docRequestIds,
                    plaintext = pt,
                    error = null,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                val errMsg = "Encrypted document block #${idx + 1} verification failed: ${e.message ?: e}"
                decryptedBlocks += DecryptedEncryptedBlockOutcome(
                    index = idx,
                    docRequestIds = block.docRequestIds,
                    plaintext = null,
                    error = errMsg,
                )
                errors += errMsg
            }
        }
    }

    val totalZkDocs = devResp.zkDocuments.size + decryptedBlocks.sumOf { it.plaintext?.zkDocuments?.size ?: 0 }
    val zkpUnverified = totalZkDocs > 0
    if (zkpUnverified) {
        errors += "Zero-Knowledge Proof verification is not supported in this web verifier " +
            "($totalZkDocs ZkDocument(s) unverified)"
    }

    val clearDocs = try {
        devResp.documents
    } catch (_: Throwable) {
        emptyList()
    }
    val clearOthers = devResp.otherDocuments
    val decryptedDocs = decryptedBlocks.filter { it.error == null }.flatMap { it.plaintext?.documents ?: emptyList() }
    val decryptedOthers = decryptedBlocks.filter { it.error == null }.flatMap { it.plaintext?.otherDocuments ?: emptyList() }
    val allVerifiedMdocs = clearDocs + decryptedDocs
    val allVerifiedOthers = clearOthers + decryptedOthers
    val totalVerifiedNonZkDocs = allVerifiedMdocs.size + allVerifiedOthers.size

    if (totalVerifiedNonZkDocs == 0 && totalZkDocs == 0) {
        errors += "Response contains no documents"
    }
    if (devResp.documentErrors.isNotEmpty()) {
        errors += "Response reported ${devResp.documentErrors.size} document error(s)"
    }

    var hasDirectDocViolation = false
    if (deviceRequest != null && coreVerifyError == null && devResp.status == DeviceResponse.STATUS_OK) {
        val satisfaction = checkDeviceRequestSatisfaction(
            deviceRequest = deviceRequest,
            documentTypeRepository = documentTypeRepository,
            clearMdocs = clearDocs,
            clearOthers = clearOthers,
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
            devResp.status == DeviceResponse.STATUS_OK &&
            devResp.documentErrors.isEmpty() &&
            zkpUnverified &&
            !hasAnyEncFailure &&
            !hasDirectDocViolation &&
            totalVerifiedNonZkDocs > 0 &&
            errors.size == 1 -> "unverified"
        coreVerifyError == null &&
            devResp.status == DeviceResponse.STATUS_OK &&
            devResp.documentErrors.isEmpty() &&
            hasAnyEncFailure &&
            !hasDirectDocViolation &&
            (clearDocs.isNotEmpty() || clearOthers.isNotEmpty() || hasAnyEncSuccess) -> "partial"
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
            trustManager = trustManager,
            atTime = atTime,
        )
    }

    return EvaluatedResponseVerification(
        verificationError = errors.distinct().joinToString("; "),
        verificationStatus = verificationStatus,
        zkpUnverified = zkpUnverified,
        decryptedBlocks = decryptedBlocks,
        issuerTrustSummary = issuerTrustSummary,
    )
}

private data class RequestSatisfactionResult(
    val errors: List<String>,
    val hasDirectDocViolation: Boolean,
)

private fun docRequestAllowsKeyless(req: DocRequest, deviceRequest: DeviceRequest): Boolean =
    deviceRequest.version != "1.0" && req.docRequestInfo?.nonKeyBoundSupported == true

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
    clearMdocs: List<MdocDocument>,
    clearOthers: List<OtherDocument>,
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

    for (block in decryptedBlocks) {
        val pt = block.plaintext ?: continue
        if (block.error != null) continue
        for (doc in pt.documents) {
            val explicitIds = doc.docRequestIds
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

private fun findMissingMdocClaims(doc: MdocDocument, req: DocRequest, reqId: Int): List<String> {
    val missing = mutableListOf<String>()
    val altSets = req.docRequestInfo?.alternativeDataElements.orEmpty()
    for ((ns, elements) in req.nameSpaces) {
        val errorsInNs = doc.errors[ns]
        for (elemId in elements.keys) {
            val presentDirect = mdocHasElement(doc, ns, elemId, reqId)
            val altSatisfied = altSets
                .filter { it.requestedElement == ElementReference(ns, elemId) }
                .any { altSpec ->
                    altSpec.alternativeElementSets.any { set ->
                        set.isNotEmpty() && set.all { ref ->
                            mdocHasElement(doc, ref.namespace, ref.dataElement, reqId)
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
    trustManager: TrustManagerInterface,
    atTime: Instant,
): String {
    var trustedNonTest = 0
    var trustedTestOnly = 0
    var untrusted = 0
    var remainingOtherBudget = DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE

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
