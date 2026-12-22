@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.EncryptedDocumentsPlaintext
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.CborDiagnosticViewer
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.renderSdJwtDetails
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64
import org.multipaz.util.toHex
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.h4
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.table
import react.dom.html.ReactHTML.tbody
import react.dom.html.ReactHTML.td
import react.dom.html.ReactHTML.textarea
import react.dom.html.ReactHTML.th
import react.dom.html.ReactHTML.thead
import react.dom.html.ReactHTML.tr
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.AlignSelf
import web.cssom.Auto
import web.cssom.Border
import web.cssom.BorderCollapse
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.Overflow
import web.cssom.OverflowWrap
import web.cssom.Padding
import web.cssom.Resize
import web.cssom.TextAlign
import web.cssom.WordBreak
import web.cssom.pct
import web.cssom.px
import web.html.InputType
import kotlin.time.Clock
import kotlin.time.Instant

external interface ResultViewerPanelProps : Props {
    var result: VerifierResponseResult?
    var docTypeRepo: DocumentTypeRepository
    var runtime: VerifierRuntime?
    var trustEntriesVersion: Int
    var hasTrustedIssuers: Boolean
    var onOpenTrustedIssuers: () -> Unit
    var onOpenInParser: (pathWithHash: String) -> Unit
    var onOpenX509Inspector: (pem: String) -> Unit
    var onBackToConfigure: () -> Unit
}

private enum class ResultViewTab {
    DECODED,
    RAW_CDN,
    ARTIFACTS,
}

private data class DecodedOtherDocState(
    val sdJwt: SdJwt? = null,
    val sdJwtKb: SdJwtKb? = null,
    val disclosedClaims: JsonObject? = null,
    val disclosedClaimsVerified: Boolean = false,
    val revocationStatus: RevocationStatus? = null,
    val rawText: String? = null,
    val error: String? = null,
    val trustResult: TrustResult? = null,
)

private val IMAGE_CLAIM_LEAF_NAMES = setOf("portrait", "picture", "photo", "signature_usual_mark")
private val SD_JWT_METADATA_KEYS = setOf(
    "iss",
    "iat",
    "nbf",
    "exp",
    "cnf",
    "vct",
    "status",
    "_sd",
    "_sd_alg",
    "_sd_jwt",
)

private fun flattenSdJwtClaims(
    obj: JsonObject,
    prefix: List<String> = emptyList(),
    depth: Int = 0,
): List<Pair<List<String>, JsonElement>> = buildList {
    if (depth > 6) return@buildList
    obj.forEach { (key, value) ->
        if (depth == 0 && key in SD_JWT_METADATA_KEYS) return@forEach
        val path = prefix + key
        if (value is JsonObject && depth < 6) {
            addAll(flattenSdJwtClaims(value, path, depth + 1))
        } else {
            add(path to value)
        }
    }
}

private suspend fun decodeSdJwtClaimsSafely(
    sdJwt: SdJwt,
    verifySignature: Boolean,
): Pair<JsonObject?, Boolean> {
    val issuerPubKey = if (verifySignature) sdJwt.x5c?.certificates?.firstOrNull()?.publicKey else null
    if (issuerPubKey != null) {
        try {
            return sdJwt.verify(issuerKey = issuerPubKey) to true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            // Fall through to unverified disclosure decoding
        }
    }
    return try {
        sdJwt.parseUnverifiedClaims() to false
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
        null to false
    }
}

private data class DecryptedEncState(
    val plaintext: EncryptedDocumentsPlaintext? = null,
    val error: String? = null,
    val mdocTrusts: List<TrustResult?> = emptyList(),
    val zkTrusts: List<TrustResult?> = emptyList(),
    val otherStates: List<DecodedOtherDocState> = emptyList(),
)

val ResultViewerPanel: FC<ResultViewerPanelProps> = FC { props ->
    var activeTab by useState(ResultViewTab.DECODED)
    var mdocTrusts by useState<Map<Int, TrustResult>>(emptyMap())
    var zkTrusts by useState<Map<Int, TrustResult>>(emptyMap())
    var otherStates by useState<Map<Int, DecodedOtherDocState>>(emptyMap())
    var encStates by useState<Map<Int, DecryptedEncState>>(emptyMap())
    var manualKeyInputs by useState<Map<Int, String>>(emptyMap())
    var manualNonceInputs by useState<Map<Int, String>>(emptyMap())
    var expandedSdJwtCards by useState<Set<String>>(emptySet())
    var trustEvalDone by useState(false)
    val evalGenRef = useRef(0)
    var revocationStates by useState<Map<String, LiveRevocationCheckState>>(emptyMap())
    val revGenRef = useRef(0)
    var copiedArtifactKey by useState<String?>(null)
    val copiedArtifactTimerRef = useRef<Int>(null)
    var overrideVerification by useState<EvaluatedResponseVerification?>(null)
    val lastResultRef = useRef<VerifierResponseResult>(null)
    val remainingBudgetRef = useRef(DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE)
    val pendingMdocCleanupTimerRef = useRef<Int>(null)
    val lastPendingMdocHexRef = useRef<String>(null)

    useEffectWithCleanup(Unit) {
        onCleanup {
            copiedArtifactTimerRef.current?.let { window.clearTimeout(it) }
            copiedArtifactTimerRef.current = null
            pendingMdocCleanupTimerRef.current?.let { timerId ->
                window.clearTimeout(timerId)
                pendingMdocCleanupTimerRef.current = null
            }
            val pendingHex = lastPendingMdocHexRef.current
            if (pendingHex != null && window.localStorage.getItem("pending_mdoc_hex") == pendingHex) {
                window.localStorage.removeItem("pending_mdoc_hex")
            }
            lastPendingMdocHexRef.current = null
        }
    }

    suspend fun evaluateOtherDoc(
        otherDoc: OtherDocument,
        rt: VerifierRuntime?,
        remainingBudget: Int,
        canEvaluateTrust: Boolean,
        atTime: Instant,
    ): Pair<DecodedOtherDocState, Int> {
        if (remainingBudget <= 0) {
            return DecodedOtherDocState(
                error = "OtherDocument decompression budget exceeded (4 MiB aggregate limit)",
            ) to 0
        }
        return try {
            val decompressed = otherDoc.decompressData(maxSize = remainingBudget)
            val nextBudget = (remainingBudget - decompressed.size).coerceAtLeast(0)
            val text = decompressed.decodeToString()
            if (otherDoc.docFormat == "dc+sd-jwt") {
                val (sdJwt, sdJwtKb) = if (text.endsWith("~")) {
                    SdJwt.fromCompactSerialization(text) to null
                } else {
                    val kb = SdJwtKb.fromCompactSerialization(text)
                    kb.sdJwt to kb
                }
                val trust = if (canEvaluateTrust) {
                    try {
                        sdJwt.x5c?.let { chain ->
                            rt?.trustManager?.verify(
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
                } else {
                    null
                }
                val revocationStatus = try {
                    sdJwt.revocationStatus
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
                val (disclosedClaims, disclosedClaimsVerified) = decodeSdJwtClaimsSafely(
                    sdJwt = sdJwt,
                    verifySignature = canEvaluateTrust,
                )
                DecodedOtherDocState(
                    sdJwt = sdJwt,
                    sdJwtKb = sdJwtKb,
                    disclosedClaims = disclosedClaims,
                    disclosedClaimsVerified = disclosedClaimsVerified,
                    revocationStatus = revocationStatus,
                    rawText = text,
                    trustResult = trust,
                ) to nextBudget
            } else {
                DecodedOtherDocState(rawText = text) to nextBudget
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            DecodedOtherDocState(error = e.message ?: e.toString()) to remainingBudget
        }
    }

    suspend fun verifyTrustOrNull(
        rt: VerifierRuntime?,
        chain: X509CertChain?,
        atTime: Instant,
        docType: String,
    ): TrustResult? {
        if (chain == null || chain.certificates.isEmpty()) return null
        return try {
            rt?.trustManager?.verify(
                chain = chain.certificates,
                atTime = atTime,
                docType = docType,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            null
        }
    }

    suspend fun decryptEncBlock(
        encDoc: EncryptedDocuments,
        privKey: EcPrivateKey,
        encParams: org.multipaz.mdoc.request.EncryptionParameters,
        res: VerifierResponseResult,
        rt: VerifierRuntime?,
        remainingBudget: Int,
        canEvaluateTrust: Boolean,
        atTime: Instant,
    ): Pair<DecryptedEncState, Int> {
        return try {
            val transcript = res.sessionTranscript
                ?: throw IllegalStateException("Missing SessionTranscript for HPKE decryption")
            val plaintext = encDoc.decrypt(
                recipientPrivateKey = AsymmetricKey.anonymous(privKey),
                encryptionParameters = encParams,
                sessionTranscript = transcript,
                deviceRequest = res.deviceRequest,
                documentTypeRepository = props.docTypeRepo,
                atTime = atTime,
            )
            if (plaintext.zkDocuments.isNotEmpty()) {
                val encSessionTranscript = EncryptedDocuments.buildSessionTranscript(
                    originalSessionTranscript = transcript,
                    encryptionParameters = encParams,
                )
                val zkRepo = defaultVerifierZkSystemRepository()
                plaintext.zkDocuments.forEachIndexed { zIdx, zkDoc ->
                    try {
                        val requestedSpec = resolveAllowedZkSpec(
                            zkDoc = zkDoc,
                            deviceRequest = res.deviceRequest,
                            scopedDocRequestIds = encDoc.docRequestIds,
                        )
                        verifyZkDocument(
                            zkDoc = zkDoc,
                            effectiveSessionTranscript = encSessionTranscript,
                            requestedSpec = requestedSpec,
                            zkSystemRepository = zkRepo,
                            atTime = atTime,
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        throw IllegalStateException(
                            "ZK document #${zIdx + 1} verification failed: ${e.message ?: e}",
                            e,
                        )
                    }
                }
            }
            val allowBlockTrust = canEvaluateTrust
            val mTrusts = if (allowBlockTrust) {
                plaintext.documents.map { doc ->
                    verifyTrustOrNull(rt, doc.issuerCertChain, atTime, doc.docType)
                }
            } else {
                emptyList()
            }
            val zTrusts = if (allowBlockTrust) {
                plaintext.zkDocuments.map { zkDoc ->
                    verifyTrustOrNull(rt, zkDoc.documentData.msoX5chain, atTime, zkDoc.documentData.docType)
                }
            } else {
                emptyList()
            }
            var budget = remainingBudget
            val oStates = plaintext.otherDocuments.map { other ->
                val (st, nextBudget) = evaluateOtherDoc(
                    otherDoc = other,
                    rt = rt,
                    remainingBudget = budget,
                    canEvaluateTrust = allowBlockTrust,
                    atTime = atTime,
                )
                budget = nextBudget
                st
            }
            DecryptedEncState(
                plaintext = plaintext,
                mdocTrusts = mTrusts,
                zkTrusts = zTrusts,
                otherStates = oStates,
            ) to budget
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            DecryptedEncState(error = e.message ?: e.toString()) to remainingBudget
        }
    }

    useEffectWithCleanup(props.result, props.trustEntriesVersion, overrideVerification) {
        val res = props.result
        val devResp = res?.deviceResponse
        val rt = props.runtime
        val gen = (evalGenRef.current ?: 0) + 1
        evalGenRef.current = gen

        val isNewResult = lastResultRef.current !== res
        if (isNewResult) {
            lastResultRef.current = res
            manualKeyInputs = emptyMap()
            manualNonceInputs = emptyMap()
            expandedSdJwtCards = emptySet()
            overrideVerification = null
        }

        mdocTrusts = emptyMap()
        zkTrusts = emptyMap()
        otherStates = emptyMap()
        encStates = emptyMap()
        trustEvalDone = false

        if (res == null || devResp == null) return@useEffectWithCleanup

        val activeOverride = if (isNewResult) null else overrideVerification
        val activeStatus = activeOverride?.verificationStatus ?: res.verificationStatus
        val activeError = activeOverride?.verificationError ?: res.verificationError
        val activeDecryptedBlocks = activeOverride?.decryptedBlocks ?: res.decryptedEncryptedBlocks
        val canEvaluateTrust = activeStatus == "verified" &&
            activeError.isEmpty() &&
            !res.zkpUnverified &&
            devResp.status == DeviceResponse.STATUS_OK
        val evalAtTime = Clock.System.now()

        val job: Job = mainScope.launch {
            val docs = try {
                devResp.documents
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                emptyList()
            }
            val mMap = linkedMapOf<Int, TrustResult>()
            if (canEvaluateTrust) {
                docs.forEachIndexed { idx, doc ->
                    if (!isActive || evalGenRef.current != gen) return@launch
                    try {
                        rt?.trustManager?.verify(
                            chain = doc.issuerCertChain.certificates,
                            atTime = evalAtTime,
                            docType = doc.docType,
                        )?.let {
                            mMap[idx] = it
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (_: Throwable) {
                    }
                }
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            mdocTrusts = mMap

            val zMap = linkedMapOf<Int, TrustResult>()
            if (canEvaluateTrust) {
                devResp.zkDocuments.forEachIndexed { idx, zkDoc ->
                    if (!isActive || evalGenRef.current != gen) return@launch
                    verifyTrustOrNull(
                        rt = rt,
                        chain = zkDoc.documentData.msoX5chain,
                        atTime = evalAtTime,
                        docType = zkDoc.documentData.docType,
                    )?.let {
                        zMap[idx] = it
                    }
                }
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            zkTrusts = zMap

            var remainingOtherBudget = DeviceResponse.DEFAULT_MAX_TOTAL_OTHER_DOCUMENTS_DECOMPRESSED_SIZE
            val oMap = linkedMapOf<Int, DecodedOtherDocState>()
            devResp.otherDocuments.forEachIndexed { idx, other ->
                if (!isActive || evalGenRef.current != gen) return@launch
                val (st, nextBudget) = evaluateOtherDoc(
                    otherDoc = other,
                    rt = rt,
                    remainingBudget = remainingOtherBudget,
                    canEvaluateTrust = canEvaluateTrust,
                    atTime = evalAtTime,
                )
                remainingOtherBudget = nextBudget
                oMap[idx] = st
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            otherStates = oMap

            val eMap = linkedMapOf<Int, DecryptedEncState>()
            if (activeDecryptedBlocks.isNotEmpty()) {
                for (outcome in activeDecryptedBlocks) {
                    if (!isActive || evalGenRef.current != gen) return@launch
                    val pt = outcome.plaintext
                    if (pt != null) {
                        val mTrusts = if (canEvaluateTrust) {
                            pt.documents.map { doc ->
                                verifyTrustOrNull(rt, doc.issuerCertChain, evalAtTime, doc.docType)
                            }
                        } else {
                            emptyList()
                        }
                        val zTrusts = if (canEvaluateTrust) {
                            pt.zkDocuments.map { zkDoc ->
                                verifyTrustOrNull(rt, zkDoc.documentData.msoX5chain, evalAtTime, zkDoc.documentData.docType)
                            }
                        } else {
                            emptyList()
                        }
                        val oStates = mutableListOf<DecodedOtherDocState>()
                        for (other in pt.otherDocuments) {
                            if (!isActive || evalGenRef.current != gen) return@launch
                            val (st, nextBudget) = evaluateOtherDoc(
                                otherDoc = other,
                                rt = rt,
                                remainingBudget = remainingOtherBudget,
                                canEvaluateTrust = canEvaluateTrust,
                                atTime = evalAtTime,
                            )
                            remainingOtherBudget = nextBudget
                            oStates += st
                        }
                        eMap[outcome.index] = DecryptedEncState(
                            plaintext = pt,
                            error = outcome.error,
                            mdocTrusts = mTrusts,
                            zkTrusts = zTrusts,
                            otherStates = oStates,
                        )
                    } else if (outcome.error != null) {
                        eMap[outcome.index] = DecryptedEncState(error = outcome.error)
                    }
                }
            } else {
                devResp.encryptedDocuments.forEachIndexed { idx, encDoc ->
                    if (!isActive || evalGenRef.current != gen) return@launch
                    val matchingReqId = encDoc.docRequestIds.firstOrNull { reqId ->
                        res.docEncryptionKeys.containsKey(reqId)
                    }
                    val privKey = matchingReqId?.let { res.docEncryptionKeys[it] }
                    val encParams = matchingReqId?.let {
                        res.deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
                    }
                    if (privKey != null && encParams != null) {
                        val (decState, nextBudget) = decryptEncBlock(
                            encDoc = encDoc,
                            privKey = privKey,
                            encParams = encParams,
                            res = res,
                            rt = rt,
                            remainingBudget = remainingOtherBudget,
                            canEvaluateTrust = canEvaluateTrust,
                            atTime = evalAtTime,
                        )
                        remainingOtherBudget = nextBudget
                        eMap[idx] = decState
                    }
                }
            }
            if (!isActive || evalGenRef.current != gen) return@launch
            remainingBudgetRef.current = remainingOtherBudget
            encStates = eMap
            trustEvalDone = true
        }
        onCleanup {
            job.cancel()
        }
    }

    fun triggerRevocationRefresh(
        cardKey: String,
        revStatus: RevocationStatus,
        trustResult: TrustResult?,
        preferJwt: Boolean,
        bypassCache: Boolean,
    ) {
        val rt = props.runtime ?: return
        val gen = revGenRef.current ?: 0
        val prev = revocationStates[cardKey] ?: LiveRevocationCheckState()
        val issuerAggUri = extractTrustedIssuerAggregationUri(trustResult) ?: prev.issuerAggregationUri
        revocationStates = revocationStates + (
            cardKey to prev.copy(
                isLoading = true,
                issuerAggregationUri = issuerAggUri,
                errorMessage = null,
            )
        )
        mainScope.launch {
            val checkRes = try {
                rt.checkRevocation(
                    revocationStatus = revStatus,
                    trustResult = trustResult,
                    preferJwt = preferJwt,
                    bypassCache = bypassCache,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                if (revGenRef.current == gen) {
                    val cur = revocationStates[cardKey] ?: prev
                    val captured = rt.collectCapturedArtifacts(
                        revocationStatus = revStatus,
                        issuerAggregationUri = issuerAggUri,
                        prevState = cur,
                    )
                    revocationStates = revocationStates + (
                        cardKey to cur.copy(
                            isLoading = false,
                            checkedAt = Clock.System.now(),
                            issuerAggregationUri = issuerAggUri,
                            errorMessage = e.message ?: e.toString(),
                            fetchedArtifacts = captured,
                        )
                    )
                }
                return@launch
            }
            if (revGenRef.current == gen) {
                val cur = revocationStates[cardKey] ?: prev
                val captured = rt.collectCapturedArtifacts(
                    revocationStatus = revStatus,
                    issuerAggregationUri = issuerAggUri,
                    prevState = cur,
                    checkResult = checkRes,
                )
                revocationStates = revocationStates + (
                    cardKey to cur.copy(
                        isLoading = false,
                        result = checkRes,
                        checkedAt = Clock.System.now(),
                        issuerAggregationUri = issuerAggUri,
                        errorMessage = null,
                        fetchedArtifacts = captured,
                    )
                )
            }
        }
    }

    fun triggerAggregationPrefetch(
        cardKey: String,
        aggregationUri: String,
        trustResult: TrustResult?,
        preferJwt: Boolean,
    ) {
        val rt = props.runtime ?: return
        val gen = revGenRef.current ?: 0
        val prev = revocationStates[cardKey] ?: LiveRevocationCheckState()
        revocationStates = revocationStates + (
            cardKey to prev.copy(
                aggregationPrefetching = true,
                aggregationResult = null,
            )
        )
        mainScope.launch {
            val aggRes = rt.prefetchRevocationAggregation(
                aggregationUri = aggregationUri,
                trustResult = trustResult,
                preferJwt = preferJwt,
                bypassCache = true,
            )
            if (revGenRef.current == gen) {
                val cur = revocationStates[cardKey] ?: prev
                val captured = rt.collectCapturedArtifacts(
                    issuerAggregationUri = aggregationUri,
                    prevState = cur,
                    aggregationResult = aggRes,
                )
                revocationStates = revocationStates + (
                    cardKey to cur.copy(
                        aggregationPrefetching = false,
                        aggregationResult = aggRes,
                        fetchedArtifacts = captured,
                    )
                )
            }
        }
    }

    useEffectWithCleanup(props.result, props.runtime, props.trustEntriesVersion, trustEvalDone, encStates, overrideVerification) {
        val gen = (revGenRef.current ?: 0) + 1
        revGenRef.current = gen
        revocationStates = emptyMap()
        val res = props.result
        val devResp = res?.deviceResponse
        val rt = props.runtime
        val activeOverride = if (res != null && lastResultRef.current === res) overrideVerification else null
        val activeStatus = activeOverride?.verificationStatus ?: res?.verificationStatus
        val activeError = activeOverride?.verificationError ?: res?.verificationError ?: ""
        val canAutoCheck = res != null &&
            devResp != null &&
            rt != null &&
            trustEvalDone &&
            res.transportError.isEmpty() &&
            activeError.isEmpty() &&
            activeStatus == "verified" &&
            !res.zkpUnverified &&
            devResp.status == DeviceResponse.STATUS_OK
        if (!canAutoCheck) {
            return@useEffectWithCleanup
        }
        val targets = mutableListOf<Triple<String, Pair<RevocationStatus, Boolean>, TrustResult?>>()
        val clearDocsList = try {
            devResp!!.documents
        } catch (_: Throwable) {
            emptyList()
        }
        clearDocsList.forEachIndexed { idx, doc ->
            val rs = try {
                doc.mso.revocationStatus
            } catch (_: Throwable) {
                null
            }
            if (rs != null) {
                targets += Triple("clear-$idx", rs to false, mdocTrusts[idx])
            }
        }
        devResp!!.otherDocuments.indices.forEach { idx ->
            val st = otherStates[idx]
            val rs = st?.revocationStatus
            if (rs != null && st.disclosedClaimsVerified) {
                targets += Triple("other-$idx", rs to true, st.trustResult)
            }
        }
        devResp.encryptedDocuments.indices.forEach { blockIdx ->
            val decState = encStates[blockIdx] ?: return@forEach
            val pt = decState.plaintext ?: return@forEach
            if (decState.error != null) return@forEach
            pt.documents.forEachIndexed { j, doc ->
                val rs = try {
                    doc.mso.revocationStatus
                } catch (_: Throwable) {
                    null
                }
                if (rs != null) {
                    targets += Triple("enc-$blockIdx-doc-$j", rs to false, decState.mdocTrusts.getOrNull(j))
                }
            }
            pt.otherDocuments.indices.forEach { j ->
                val st = decState.otherStates.getOrNull(j)
                val rs = st?.revocationStatus
                if (rs != null && st.disclosedClaimsVerified) {
                    targets += Triple("enc-$blockIdx-other-$j", rs to true, st.trustResult)
                }
            }
        }
        if (targets.isEmpty()) {
            return@useEffectWithCleanup
        }
        val revJob: Job = mainScope.launch {
            for ((cardKey, statusAndPref, tr) in targets) {
                if (!isActive || revGenRef.current != gen) return@launch
                val (rs, preferJwt) = statusAndPref
                val issuerAggUri = extractTrustedIssuerAggregationUri(tr)
                revocationStates = revocationStates + (
                    cardKey to LiveRevocationCheckState(
                        isLoading = true,
                        issuerAggregationUri = issuerAggUri,
                    )
                )
                val checkRes = try {
                    rt!!.checkRevocation(
                        revocationStatus = rs,
                        trustResult = tr,
                        preferJwt = preferJwt,
                        bypassCache = false,
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (e: Throwable) {
                    if (!isActive || revGenRef.current != gen) return@launch
                    val captured = rt!!.collectCapturedArtifacts(
                        revocationStatus = rs,
                        issuerAggregationUri = issuerAggUri,
                    )
                    revocationStates = revocationStates + (
                        cardKey to LiveRevocationCheckState(
                            isLoading = false,
                            checkedAt = Clock.System.now(),
                            issuerAggregationUri = issuerAggUri,
                            errorMessage = e.message ?: e.toString(),
                            fetchedArtifacts = captured,
                        )
                    )
                    continue
                }
                if (!isActive || revGenRef.current != gen) return@launch
                val captured = rt!!.collectCapturedArtifacts(
                    revocationStatus = rs,
                    issuerAggregationUri = issuerAggUri,
                    checkResult = checkRes,
                )
                revocationStates = revocationStates + (
                    cardKey to LiveRevocationCheckState(
                        isLoading = false,
                        result = checkRes,
                        checkedAt = Clock.System.now(),
                        issuerAggregationUri = issuerAggUri,
                        fetchedArtifacts = captured,
                    )
                )
            }
        }
        onCleanup {
            revJob.cancel()
        }
    }

    fun ChildrenBuilder.renderMdocCard(
        doc: MdocDocument,
        trustResult: TrustResult?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
        claimsVerified: Boolean,
        checkTime: Instant,
    ) {
        val docTypeMeta = props.docTypeRepo.getDocumentTypeForMdoc(doc.docType)
        val displayTitle = docTypeMeta?.displayName ?: doc.docType
        val isKeyless = doc.deviceAuth == null
        val authLabel = when (doc.deviceAuth) {
            is DeviceAuth.Signature -> "DeviceSigned: ECDSA"
            is DeviceAuth.Mac -> "DeviceSigned: MAC"
            null -> "⚠ Keyless (No DeviceAuth)"
        }
        val mso = try {
            doc.mso
        } catch (_: Throwable) {
            null
        }
        val issuerChain = try {
            doc.issuerCertChain
        } catch (_: Throwable) {
            null
        }
        val txResponses = try {
            doc.transactionResponse
        } catch (_: Throwable) {
            emptyMap()
        }

        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(if (claimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 12.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 12.px
                }
            }

            if (!claimsVerified) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color("#fecaca")
                    }
                    +"⚠ UNVERIFIED CLAIMS — DeviceResponse verification did not pass; do not trust these claims."
                }
            }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.flexStart; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h4 {
                        css { fontSize = 16.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +displayTitle
                    }
                    span {
                        css { fontFamily = FontFamily.monospace; fontSize = 11.px; color = Color(VerifierColors.SKY_400); overflowWrap = OverflowWrap.anywhere }
                        +doc.docType
                    }
                    doc.docRequestIds?.let { ids ->
                        span {
                            css {
                                background = Color("#312e81")
                                color = Color("#c7d2fe")
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"docRequestIds: ${ids.joinToString(", ")}"
                        }
                    }
                    if (hpkeDecryptedBadge) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"HPKE DECRYPTED"
                        }
                    }
                }
                span {
                    css {
                        background = Color(if (isKeyless) "#78350f" else VerifierColors.SLATE_900)
                        color = Color(if (isKeyless) VerifierColors.AMBER_400 else VerifierColors.SLATE_300)
                        border = Border(1.px, LineStyle.solid, Color(if (isKeyless) VerifierColors.AMBER_500 else VerifierColors.SLATE_700))
                        padding = Padding(3.px, 9.px)
                        borderRadius = 6.px
                        fontSize = 11.px
                        if (isKeyless) {
                            fontWeight = FontWeight.bold
                        }
                    }
                    +authLabel
                }
            }

            renderTrustBadge(trustResult, props.hasTrustedIssuers, props.onOpenTrustedIssuers, trustAllowed = claimsVerified)

            if (mso != null) {
                val msoExpired = checkTime > mso.validUntil
                val msoNotYetValid = checkTime < mso.validFrom
                div {
                    css {
                        display = Display.flex
                        gap = 14.px
                        flexWrap = FlexWrap.wrap
                        alignItems = AlignItems.center
                        fontSize = 11.px
                        color = Color(VerifierColors.SLATE_300)
                        background = Color(VerifierColors.SLATE_900)
                        padding = Padding(8.px, 12.px)
                        borderRadius = 8.px
                    }
                    span { +"MSO v${mso.version}" }
                    span { +"Digest: ${mso.digestAlgorithm.name}" }
                    span { +"Signed: ${formatInstant(mso.signedAt)}" }
                    span { +"Valid: ${formatInstant(mso.validFrom)} → ${formatInstant(mso.validUntil)}" }
                    mso.expectedUpdate?.let { exp -> span { +"Expected Update: ${formatInstant(exp)}" } }
                    if (msoExpired) {
                        span {
                            css {
                                background = Color("#7f1d1d")
                                color = Color("#fecaca")
                                padding = Padding(2.px, 6.px)
                                borderRadius = 4.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"EXPIRED"
                        }
                    } else if (msoNotYetValid) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 6.px)
                                borderRadius = 4.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"NOT YET VALID"
                        }
                    }
                }
            }

            // Issuer-Signed Namespaces
            doc.issuerNamespaces.data.forEach { (nsName, elems) ->
                val mdocNs = docTypeMeta?.mdocDocumentType?.namespaces?.get(nsName)
                div {
                    key = nsName
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    div {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SKY_400); fontFamily = FontFamily.monospace; overflowWrap = OverflowWrap.anywhere }
                        +"IssuerSigned • $nsName (${elems.size} elements)"
                    }
                    div {
                        css { width = 100.pct; overflowX = Auto.auto }
                        table {
                            css {
                                width = 100.pct
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                borderRadius = 8.px
                                background = Color(VerifierColors.SLATE_950)
                            }
                            thead {
                                tr {
                                    th {
                                        css { textAlign = TextAlign.left; padding = Padding(6.px, 10.px); fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                        +"Element"
                                    }
                                    th {
                                        css { textAlign = TextAlign.left; padding = Padding(6.px, 10.px); fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                        +"Value"
                                    }
                                }
                            }
                            tbody {
                                elems.forEach { (elemId, signedItem) ->
                                    val elementMeta = mdocNs?.dataElements?.get(elemId)
                                    val displayLabel = elementMeta?.attribute?.displayName
                                    val itemVal = signedItem.dataElementValue
                                    val rendered = elementMeta?.renderValue(itemVal)
                                        ?: Cdn.encode(itemVal, CdnGeneratorOptions.Pretty)
                                    val imgBstr = (itemVal as? Bstr)?.value
                                    val imgMime = imgBstr?.let { detectImageMime(it.toByteArray()) }

                                    tr {
                                        key = elemId
                                        css { borderTop = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800)) }
                                        td {
                                            css { padding = Padding(6.px, 10.px); fontSize = 12.px; color = Color(VerifierColors.SLATE_100); overflowWrap = OverflowWrap.anywhere }
                                            div {
                                                css { fontWeight = FontWeight.bold }
                                                +(displayLabel ?: elemId)
                                            }
                                            if (displayLabel != null) {
                                                div {
                                                    css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400); overflowWrap = OverflowWrap.anywhere }
                                                    +elemId
                                                }
                                            }
                                        }
                                        td {
                                            css { padding = Padding(6.px, 10.px); fontSize = 12.px; color = Color(VerifierColors.SLATE_100); wordBreak = WordBreak.breakAll }
                                            if (imgMime != null && imgBstr != null) {
                                                div {
                                                    css { display = Display.flex; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 10.px }
                                                    img {
                                                        src = "data:$imgMime;base64,${imgBstr.toBase64()}"
                                                        alt = elemId
                                                        css { maxHeight = 120.px; borderRadius = 8.px; border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700)) }
                                                    }
                                                    span {
                                                        css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                                        +"$imgMime (${imgBstr.size} bytes)"
                                                    }
                                                }
                                            } else {
                                                pre {
                                                    css {
                                                        margin = 0.px
                                                        fontFamily = FontFamily.monospace
                                                        fontSize = 11.px
                                                        whiteSpace = web.cssom.WhiteSpace.preWrap
                                                    }
                                                    +rendered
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

            // Device-Signed Namespaces
            if (doc.deviceNamespaces.data.isNotEmpty()) {
                doc.deviceNamespaces.data.forEach { (nsName, elems) ->
                    div {
                        key = "dev-$nsName"
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        div {
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(if (claimsVerified) VerifierColors.AMBER_400 else "#fca5a5"); fontFamily = FontFamily.monospace; overflowWrap = OverflowWrap.anywhere }
                            +if (claimsVerified) "DeviceSigned (Holder-Asserted, Not Issuer-Signed) • $nsName" else "DeviceSigned (UNVERIFIED) • $nsName"
                        }
                        elems.forEach { (k, v) ->
                            div {
                                key = k
                                css {
                                    fontSize = 11.px
                                    fontFamily = FontFamily.monospace
                                    background = Color(VerifierColors.SLATE_950)
                                    padding = Padding(6.px, 10.px)
                                    borderRadius = 6.px
                                    color = Color(VerifierColors.SLATE_100)
                                    overflowWrap = OverflowWrap.anywhere
                                }
                                +"$k = ${Cdn.encode(v, CdnGeneratorOptions.Default)}"
                            }
                        }
                    }
                }
            }

            // Transaction responses
            if (txResponses.isNotEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        borderRadius = 8.px
                        padding = 10.px
                    }
                    div {
                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.AMBER_400) }
                        +"Transaction Responses"
                    }
                    txResponses.forEach { (txId, mapVal) ->
                        div {
                            key = txId
                            css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_100); marginTop = 4.px }
                            +"$txId → ${mapVal.entries.joinToString(", ") { "${it.key}=${Cdn.encode(it.value)}" }}"
                        }
                    }
                }
            }

            if (doc.errors.isNotEmpty()) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 11.px
                        color = Color("#fecaca")
                    }
                    +"Document Data Element Errors: ${doc.errors}"
                }
            }

            mso?.revocationStatus?.let { revStatus ->
                val liveAllowed = claimsVerified && props.runtime != null
                renderRevocationStatusSection(
                    revocationStatus = revStatus,
                    liveState = revocationStates[cardKey],
                    onRefresh = if (liveAllowed) {
                        { bypassCache ->
                            triggerRevocationRefresh(
                                cardKey = cardKey,
                                revStatus = revStatus,
                                trustResult = trustResult,
                                preferJwt = false,
                                bypassCache = bypassCache,
                            )
                        }
                    } else {
                        null
                    },
                    onPrefetchAggregation = if (liveAllowed) {
                        { aggUri ->
                            triggerAggregationPrefetch(
                                cardKey = cardKey,
                                aggregationUri = aggUri,
                                trustResult = trustResult,
                                preferJwt = false,
                            )
                        }
                    } else {
                        null
                    },
                )
            }

            if (issuerChain != null) {
                renderCertChainSection("Issuer Certificate Chain", issuerChain, checkTime, props.onOpenX509Inspector)
            }
        }
    }

    fun ChildrenBuilder.renderOtherDocCard(
        otherDoc: OtherDocument,
        state: DecodedOtherDocState?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
        claimsVerified: Boolean,
        checkTime: Instant,
    ) {
        val sdJwt = state?.sdJwt
        val isKeylessSdJwt = otherDoc.docFormat == "dc+sd-jwt" && sdJwt != null && state.sdJwtKb == null
        val effectiveClaimsVerified = if (otherDoc.docFormat == "dc+sd-jwt" && sdJwt != null) {
            claimsVerified && state.disclosedClaimsVerified
        } else {
            claimsVerified
        }
        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(
                    1.px,
                    LineStyle.solid,
                    Color(if (effectiveClaimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400),
                )
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 12.px
                }
            }
            if (!effectiveClaimsVerified) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color("#fecaca")
                    }
                    +"⚠ UNVERIFIED CLAIMS — Issuer signature or DeviceResponse verification did not pass; treat this OtherDocument as unverified."
                }
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h4 {
                        css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"OtherDocument (${otherDoc.docFormat})"
                    }
                    otherDoc.docRequestIds?.let { ids ->
                        span {
                            css {
                                background = Color("#312e81")
                                color = Color("#c7d2fe")
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"docRequestIds: ${ids.joinToString(", ")}"
                        }
                    }
                    if (hpkeDecryptedBadge) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"HPKE DECRYPTED"
                        }
                    }
                }
                if (sdJwt != null) {
                    span {
                        css {
                            background = Color(if (isKeylessSdJwt) "#78350f" else VerifierColors.SLATE_900)
                            color = Color(if (isKeylessSdJwt) VerifierColors.AMBER_400 else VerifierColors.SLATE_300)
                            border = Border(1.px, LineStyle.solid, Color(if (isKeylessSdJwt) VerifierColors.AMBER_500 else VerifierColors.SLATE_700))
                            padding = Padding(3.px, 9.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            if (isKeylessSdJwt) {
                                fontWeight = FontWeight.bold
                            }
                        }
                        +if (isKeylessSdJwt) "⚠ Keyless (No Key Binding)" else "Key Binding: SD-JWT+KB"
                    }
                }
            }
            if (otherDoc.docFormat == "dc+sd-jwt") {
                renderTrustBadge(
                    state?.trustResult,
                    props.hasTrustedIssuers,
                    props.onOpenTrustedIssuers,
                    trustAllowed = effectiveClaimsVerified,
                )
            }
            if (sdJwt != null) {
                val sdValidFrom = try {
                    sdJwt.validFrom
                } catch (_: Throwable) {
                    null
                }
                val sdValidUntil = try {
                    sdJwt.validUntil
                } catch (_: Throwable) {
                    null
                }
                val sdExpired = sdValidUntil != null && checkTime > sdValidUntil
                val sdNotYetValid = sdValidFrom != null && checkTime < sdValidFrom
                if (sdValidFrom != null || sdValidUntil != null) {
                    div {
                        css {
                            display = Display.flex
                            gap = 10.px
                            flexWrap = FlexWrap.wrap
                            alignItems = AlignItems.center
                            fontSize = 11.px
                            color = Color(VerifierColors.SLATE_300)
                            background = Color(VerifierColors.SLATE_900)
                            padding = Padding(6.px, 10.px)
                            borderRadius = 8.px
                        }
                        sdValidFrom?.let { span { +"nbf: ${formatInstant(it)}" } }
                        sdValidUntil?.let { span { +"exp: ${formatInstant(it)}" } }
                        if (sdExpired) {
                            span {
                                css {
                                    background = Color("#7f1d1d")
                                    color = Color("#fecaca")
                                    padding = Padding(2.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +"EXPIRED"
                            }
                        } else if (sdNotYetValid) {
                            span {
                                css {
                                    background = Color("#78350f")
                                    color = Color(VerifierColors.AMBER_400)
                                    padding = Padding(2.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +"NOT YET VALID"
                            }
                        }
                    }
                }
            }
            when {
                state == null -> p {
                    css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                    +"Decompressing payload..."
                }
                state.error != null -> div {
                    css { fontSize = 12.px; color = Color("#fca5a5") }
                    +"Failed to decode ${otherDoc.docFormat}: ${state.error}"
                }
                state.sdJwt != null -> {
                    state.revocationStatus?.let { revStatus ->
                        val liveAllowed = claimsVerified && state.disclosedClaimsVerified && props.runtime != null
                        renderRevocationStatusSection(
                            revocationStatus = revStatus,
                            liveState = revocationStates[cardKey],
                            onRefresh = if (liveAllowed) {
                                { bypassCache ->
                                    triggerRevocationRefresh(
                                        cardKey = cardKey,
                                        revStatus = revStatus,
                                        trustResult = state.trustResult,
                                        preferJwt = true,
                                        bypassCache = bypassCache,
                                    )
                                }
                            } else {
                                null
                            },
                            onPrefetchAggregation = if (liveAllowed) {
                                { aggUri ->
                                    triggerAggregationPrefetch(
                                        cardKey = cardKey,
                                        aggregationUri = aggUri,
                                        trustResult = state.trustResult,
                                        preferJwt = true,
                                    )
                                }
                            } else {
                                null
                            },
                        )
                    }
                    val claimsJson = state.disclosedClaims
                    val claimRows = if (claimsJson != null) flattenSdJwtClaims(claimsJson) else emptyList()
                    val jsonMeta = state.sdJwt.credentialType?.let { vct ->
                        props.docTypeRepo.getDocumentTypeForJson(vct)?.jsonDocumentType
                    }
                    if (claimRows.isNotEmpty()) {
                        div {
                            css { width = 100.pct; overflowX = Auto.auto }
                            table {
                                css { width = 100.pct; borderCollapse = BorderCollapse.collapse; fontSize = 12.px }
                                thead {
                                    tr {
                                        th {
                                            css {
                                                textAlign = TextAlign.start
                                                padding = 6.px
                                                color = Color(VerifierColors.SLATE_400)
                                                borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            }
                                            +"Claim Path"
                                        }
                                        th {
                                            css {
                                                textAlign = TextAlign.start
                                                padding = 6.px
                                                color = Color(VerifierColors.SLATE_400)
                                                borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            }
                                            +"Value"
                                        }
                                    }
                                }
                                tbody {
                                    claimRows.forEachIndexed { cIdx, (path, elem) ->
                                        val rawPrimStr = (elem as? JsonPrimitive)?.takeIf { it.isString }?.content
                                        val leafPathName = path.lastOrNull()?.lowercase()
                                        val docAttr = jsonMeta?.let { jdt ->
                                            if (path.size == 1) {
                                                jdt.claims[path[0]]
                                            } else {
                                                jdt.claims[path[0]]?.embeddedAttributes?.find { it.identifier == path[1] }
                                            }
                                        }
                                        val isPictureCandidate = rawPrimStr != null && (
                                            docAttr?.type == DocumentAttributeType.Picture ||
                                                leafPathName in IMAGE_CLAIM_LEAF_NAMES ||
                                                rawPrimStr.trimStart().startsWith("data:image/", ignoreCase = true)
                                            )
                                        val safeImageDataUri = if (isPictureCandidate) {
                                            decodeSafeRasterImageDataUri(rawPrimStr!!)
                                        } else {
                                            null
                                        }
                                        tr {
                                            key = "sdjwt-claim-$cIdx"
                                            td {
                                                css {
                                                    padding = 6.px
                                                    borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                    fontFamily = FontFamily.monospace
                                                    color = Color(VerifierColors.SLATE_300)
                                                    overflowWrap = OverflowWrap.anywhere
                                                }
                                                +path.joinToString(".")
                                            }
                                            td {
                                                css {
                                                    padding = 6.px
                                                    borderBottom = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                    color = Color(VerifierColors.SLATE_100)
                                                    wordBreak = WordBreak.breakAll
                                                }
                                                if (safeImageDataUri != null) {
                                                    img {
                                                        src = safeImageDataUri
                                                        alt = leafPathName ?: "portrait"
                                                        css {
                                                            maxWidth = 120.px
                                                            maxHeight = 140.px
                                                            borderRadius = 6.px
                                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                                        }
                                                    }
                                                } else {
                                                    val displayVal = when (elem) {
                                                        is JsonPrimitive -> if (elem.isString) elem.content else elem.toString()
                                                        else -> elem.toString()
                                                    }
                                                    +displayVal
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if (claimsJson != null) {
                        p {
                            css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); margin = 0.px }
                            +"No disclosed identity claims."
                        }
                    }

                    val isSdExpanded = cardKey in expandedSdJwtCards
                    button {
                        css {
                            alignSelf = AlignSelf.flexStart
                            padding = Padding(4.px, 10.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            background = Color(VerifierColors.SLATE_900)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 11.px
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            expandedSdJwtCards = if (isSdExpanded) {
                                expandedSdJwtCards - cardKey
                            } else {
                                expandedSdJwtCards + cardKey
                            }
                        }
                        +if (isSdExpanded) "Hide Raw SD-JWT Inspector" else "Inspect Disclosed SD-JWT"
                    }
                    if (isSdExpanded) {
                        div {
                            css {
                                background = Color(VerifierColors.SLATE_950)
                                borderRadius = 8.px
                                padding = 10.px
                            }
                            renderSdJwtDetails(
                                sdjwt = state.sdJwt,
                                parsedSdJwtKb = state.sdJwtKb,
                                processedPayload = state.disclosedClaims,
                                isPayloadVerified = effectiveClaimsVerified,
                            )
                        }
                    }
                    state.sdJwt.x5c?.let { chain ->
                        renderCertChainSection("SD-JWT Issuer x5c Chain", chain, checkTime, props.onOpenX509Inspector)
                    }
                }
                else -> pre {
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 11.px
                        fontFamily = FontFamily.monospace
                        color = Color(VerifierColors.SLATE_100)
                        whiteSpace = web.cssom.WhiteSpace.preWrap
                    }
                    +(state.rawText ?: "")
                }
            }
        }
    }

    fun ChildrenBuilder.renderZkDocCard(
        zkDoc: ZkDocument,
        trustResult: TrustResult?,
        hpkeDecryptedBadge: Boolean,
        cardKey: String,
        claimsVerified: Boolean,
        checkTime: Instant,
    ) {
        val data = zkDoc.documentData
        div {
            key = cardKey
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(if (claimsVerified) VerifierColors.SLATE_700 else VerifierColors.RED_400))
                borderRadius = 12.px
                padding = 16.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 10.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 12.px
                }
            }
            if (!claimsVerified) {
                div {
                    css {
                        background = Color("#450a0a")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color("#fecaca")
                    }
                    +"⚠ UNVERIFIED CLAIMS — Zero-Knowledge Proof verification failed or did not complete; treat this ZkDocument as unverified."
                }
            }
            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h4 {
                        css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.VIOLET_400) }
                        +"ZK Document (${data.docType}) — Circuit: ${data.zkSystemSpecId}"
                    }
                    zkDoc.docRequestIds?.let { ids ->
                        span {
                            css {
                                background = Color("#312e81")
                                color = Color("#c7d2fe")
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"docRequestIds: ${ids.joinToString(", ")}"
                        }
                    }
                    if (claimsVerified) {
                        span {
                            css {
                                background = Color("#064e3b")
                                color = Color(VerifierColors.EMERALD_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"ZKP VERIFIED"
                        }
                    }
                    if (hpkeDecryptedBadge) {
                        span {
                            css {
                                background = Color("#78350f")
                                color = Color(VerifierColors.AMBER_400)
                                padding = Padding(2.px, 7.px)
                                borderRadius = 6.px
                                fontSize = 10.px
                                fontWeight = FontWeight.bold
                            }
                            +"HPKE DECRYPTED"
                        }
                    }
                }
            }
            renderTrustBadge(trustResult, props.hasTrustedIssuers, props.onOpenTrustedIssuers, trustAllowed = claimsVerified)
            div {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                +"Timestamp: ${formatInstant(data.timestamp)} • Proof Size: ${zkDoc.proof.size} bytes"
            }
            data.issuerSigned.forEach { (ns, elems) ->
                div {
                    key = ns
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        padding = 10.px
                        borderRadius = 8.px
                        fontSize = 11.px
                        fontFamily = FontFamily.monospace
                        overflowWrap = OverflowWrap.anywhere
                    }
                    div { css { color = Color(VerifierColors.SKY_400); fontWeight = FontWeight.bold }; +ns }
                    elems.forEach { (k, v) ->
                        div {
                            key = k
                            +"$k = ${Cdn.encode(v, CdnGeneratorOptions.Default)}"
                        }
                    }
                }
            }
            data.msoX5chain?.let { chain ->
                renderCertChainSection("ZK MSO Certificate Chain", chain, checkTime, props.onOpenX509Inspector)
            }
        }
    }

    val res = props.result
    if (res == null) {
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 14.px
                padding = 32.px
                textAlign = TextAlign.center
                color = Color(VerifierColors.SLATE_400)
            }
            +"No active response yet. Configure and invoke a request to inspect results here."
        }
        return@FC
    }

    val devResp = res.deviceResponse
    val clearDocs = try {
        devResp?.documents ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }
    val currentOverride = if (lastResultRef.current === res) overrideVerification else null
    val effectiveVerificationStatus = currentOverride?.verificationStatus ?: res.verificationStatus
    val effectiveVerificationError = currentOverride?.verificationError ?: res.verificationError
    val verifiedOk = devResp != null &&
        res.transportError.isEmpty() &&
        effectiveVerificationError.isEmpty() &&
        effectiveVerificationStatus == "verified" &&
        !res.zkpUnverified &&
        devResp.status == DeviceResponse.STATUS_OK
    val allTrustResults: List<TrustResult?> = if (devResp != null) {
        buildList {
            clearDocs.indices.forEach { add(mdocTrusts[it]) }
            devResp.zkDocuments.indices.forEach { add(zkTrusts[it]) }
            devResp.otherDocuments.forEachIndexed { idx, other ->
                if (other.docFormat == "dc+sd-jwt") {
                    val st = otherStates[idx]
                    add(if (st?.disclosedClaimsVerified == true) st.trustResult else null)
                }
            }
            encStates.values.forEach { encState ->
                val pt = encState.plaintext
                if (pt != null) {
                    pt.documents.indices.forEach { j -> add(encState.mdocTrusts.getOrNull(j)) }
                    pt.zkDocuments.indices.forEach { j -> add(encState.zkTrusts.getOrNull(j)) }
                    pt.otherDocuments.forEachIndexed { j, other ->
                        if (other.docFormat == "dc+sd-jwt") {
                            val st = encState.otherStates.getOrNull(j)
                            add(if (st?.disclosedClaimsVerified == true) st.trustResult else null)
                        }
                    }
                }
            }
        }
    } else {
        emptyList()
    }
    val hasUndecryptedBlocks = devResp != null &&
        devResp.encryptedDocuments.indices.any { idx -> encStates[idx]?.plaintext == null }
    val hasUnverifiedSdJwt = devResp != null && (
        devResp.otherDocuments.withIndex().any { (idx, other) ->
            other.docFormat == "dc+sd-jwt" && otherStates[idx]?.disclosedClaimsVerified != true
        } || encStates.values.any { encState ->
            val pt = encState.plaintext ?: return@any false
            pt.otherDocuments.withIndex().any { (j, other) ->
                other.docFormat == "dc+sd-jwt" && encState.otherStates.getOrNull(j)?.disclosedClaimsVerified != true
            }
        }
    )
    val hasCheckableCreds = allTrustResults.isNotEmpty()
    val allTrustedNonTest = allTrustResults.all { tr ->
        tr != null && tr.isTrusted && tr.trustPoints.none { it.metadata.testOnly }
    }
    val hasTrustedRevoked = verifiedOk && revocationStates.values.any { st ->
        val r = st.result
        r != null && r.isTrusted && r.state == RevocationCheckState.INVALID
    }
    val hasTrustedSuspended = verifiedOk && revocationStates.values.any { st ->
        val r = st.result
        r != null && r.isTrusted && r.state == RevocationCheckState.SUSPENDED
    }
    val checkTime = Clock.System.now()
    fun collectRevocationDisplayCollection(): RevocationDisplayCollection {
        val revReferences = buildList {
            clearDocs.forEachIndexed { idx, doc ->
                val rs = try {
                    doc.mso.revocationStatus
                } catch (_: Throwable) {
                    null
                }
                val state = revocationStates["clear-$idx"]
                if (rs != null || state != null) {
                    val statusUris = revocationStatusUris(rs)
                    val embeddedCerts = revocationStatusEmbeddedCerts(rs)
                    add(
                        RevocationArtifactReference(
                            sourceLabel = "Document #${idx + 1} (${doc.docType})",
                            statusUri = statusUris.firstOrNull(),
                            additionalStatusUris = statusUris.drop(1),
                            aggregationUri = state?.result?.aggregationUri ?: state?.issuerAggregationUri,
                            prefetchedListUris = state?.aggregationResult?.listUris.orEmpty(),
                            embeddedCertificate = embeddedCerts.firstOrNull(),
                            additionalEmbeddedCertificates = embeddedCerts.drop(1),
                            liveState = state,
                        )
                    )
                }
            }
            devResp?.otherDocuments?.forEachIndexed { idx, other ->
                val st = otherStates[idx]
                val rs = st?.revocationStatus
                val state = revocationStates["other-$idx"]
                if (rs != null || state != null) {
                    val statusUris = revocationStatusUris(rs)
                    val embeddedCerts = revocationStatusEmbeddedCerts(rs)
                    add(
                        RevocationArtifactReference(
                            sourceLabel = "OtherDocument #${idx + 1} (${other.docFormat})",
                            statusUri = statusUris.firstOrNull(),
                            additionalStatusUris = statusUris.drop(1),
                            aggregationUri = state?.result?.aggregationUri ?: state?.issuerAggregationUri,
                            prefetchedListUris = state?.aggregationResult?.listUris.orEmpty(),
                            embeddedCertificate = embeddedCerts.firstOrNull(),
                            additionalEmbeddedCertificates = embeddedCerts.drop(1),
                            liveState = state,
                        )
                    )
                }
            }
            devResp?.encryptedDocuments?.indices?.forEach { blockIdx ->
                val decState = encStates[blockIdx] ?: return@forEach
                val pt = decState.plaintext ?: return@forEach
                pt.documents.forEachIndexed { j, doc ->
                    val rs = try {
                        doc.mso.revocationStatus
                    } catch (_: Throwable) {
                        null
                    }
                    val state = revocationStates["enc-$blockIdx-doc-$j"]
                    if (rs != null || state != null) {
                        val statusUris = revocationStatusUris(rs)
                        val embeddedCerts = revocationStatusEmbeddedCerts(rs)
                        add(
                            RevocationArtifactReference(
                                sourceLabel = "Encrypted #${blockIdx + 1} Doc #${j + 1} (${doc.docType})",
                                statusUri = statusUris.firstOrNull(),
                                additionalStatusUris = statusUris.drop(1),
                                aggregationUri = state?.result?.aggregationUri ?: state?.issuerAggregationUri,
                                prefetchedListUris = state?.aggregationResult?.listUris.orEmpty(),
                                embeddedCertificate = embeddedCerts.firstOrNull(),
                                additionalEmbeddedCertificates = embeddedCerts.drop(1),
                                liveState = state,
                            )
                        )
                    }
                }
                pt.otherDocuments.forEachIndexed { j, other ->
                    val st = decState.otherStates.getOrNull(j)
                    val rs = st?.revocationStatus
                    val state = revocationStates["enc-$blockIdx-other-$j"]
                    if (rs != null || state != null) {
                        val statusUris = revocationStatusUris(rs)
                        val embeddedCerts = revocationStatusEmbeddedCerts(rs)
                        add(
                            RevocationArtifactReference(
                                sourceLabel = "Encrypted #${blockIdx + 1} Other #${j + 1} (${other.docFormat})",
                                statusUri = statusUris.firstOrNull(),
                                additionalStatusUris = statusUris.drop(1),
                                aggregationUri = state?.result?.aggregationUri ?: state?.issuerAggregationUri,
                                prefetchedListUris = state?.aggregationResult?.listUris.orEmpty(),
                                embeddedCertificate = embeddedCerts.firstOrNull(),
                                additionalEmbeddedCertificates = embeddedCerts.drop(1),
                                liveState = state,
                            )
                        )
                    }
                }
            }
        }
        return collectRevocationArtifactsForDisplay(
            references = revReferences,
            store = props.runtime?.revocationArtifactStore,
        )
    }

    val (statusBg, statusFg, statusLabel) = when {
        res.transportError.isNotEmpty() -> Triple("#7f1d1d", "#fecaca", "TRANSPORT ERROR")
        effectiveVerificationStatus == "failed" -> Triple("#7f1d1d", "#fecaca", "VERIFICATION FAILED")
        res.zkpUnverified -> Triple("#78350f", VerifierColors.AMBER_400, "UNVERIFIED • ZKP NOT CHECKED")
        effectiveVerificationStatus == "partial" -> Triple("#78350f", VerifierColors.AMBER_400, "PARTIALLY VERIFIED")
        hasTrustedRevoked -> Triple("#7f1d1d", "#fecaca", "CREDENTIAL REVOKED")
        hasTrustedSuspended -> Triple("#78350f", VerifierColors.AMBER_400, "CREDENTIAL SUSPENDED")
        verifiedOk -> if (
            trustEvalDone &&
            hasCheckableCreds &&
            !hasUndecryptedBlocks &&
            !hasUnverifiedSdJwt &&
            allTrustedNonTest
        ) {
            Triple("#064e3b", VerifierColors.EMERALD_400, "VERIFIED")
        } else {
            Triple("#78350f", VerifierColors.AMBER_400, "VERIFIED • CHECK TRUST")
        }
        else -> Triple("#7f1d1d", "#fecaca", "VERIFICATION FAILED")
    }

    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 14.px
            padding = 18.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 14.px
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 12.px
            }
        }

        // Top Summary Strip
        div {
            css {
                background = Color(VerifierColors.SLATE_800)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 10.px
                padding = 14.px
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 10.px
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                div {
                    css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                    h3 {
                        css { fontSize = 17.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +res.title
                    }
                    span {
                        css {
                            background = Color("#312e81")
                            color = Color("#e0e7ff")
                            padding = Padding(2.px, 8.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +res.transport.label
                    }
                    span {
                        css {
                            background = Color(statusBg)
                            color = Color(statusFg)
                            padding = Padding(2.px, 8.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                        }
                        +statusLabel
                    }
                }
                div {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                    val statusNum = devResp?.status?.toString() ?: "—"
                    +"Time: ${formatTimestampMs(res.timestampEpochMs)} • DeviceResponse.status=$statusNum • Clear: ${clearDocs.size} • Other: ${devResp?.otherDocuments?.size ?: 0} • Encrypted: ${devResp?.encryptedDocuments?.size ?: 0} • ZK: ${devResp?.zkDocuments?.size ?: 0}"
                }
            }

            button {
                css {
                    padding = Padding(7.px, 12.px)
                    borderRadius = 8.px
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                    background = Color(VerifierColors.SLATE_900)
                    color = Color(VerifierColors.SLATE_100)
                    fontSize = 12.px
                    fontWeight = FontWeight.bold
                    cursor = Cursor.pointer
                }
                onClick = { props.onBackToConfigure() }
                +"← Back to Request Workbench"
            }
        }

        if (res.transportError.isNotEmpty()) {
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                    borderRadius = 8.px
                    padding = 12.px
                    fontSize = 12.px
                    color = Color("#fecaca")
                }
                +"Transport Error: ${res.transportError}"
            }
        }

        if (effectiveVerificationError.isNotEmpty()) {
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                    borderRadius = 8.px
                    padding = 12.px
                    fontSize = 12.px
                    color = Color("#fecaca")
                }
                +"Verification Error: $effectiveVerificationError"
            }
        }

        // Sub-tabs
        div {
            css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
            listOf(
                ResultViewTab.DECODED to "Decoded Credentials",
                ResultViewTab.RAW_CDN to "Raw CBOR / CDN",
                ResultViewTab.ARTIFACTS to "Hex & Artifacts",
            ).forEach { (tab, text) ->
                val active = activeTab == tab
                button {
                    css {
                        padding = Padding(6.px, 12.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700))
                        background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                        color = Color("#ffffff")
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { activeTab = tab }
                    +text
                }
            }
        }

        when (activeTab) {
            ResultViewTab.DECODED -> {
                if (devResp == null) {
                    p {
                        css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                        +"No DeviceResponse decoded for this transaction."
                    }
                } else {
                    clearDocs.forEachIndexed { idx, doc ->
                        renderMdocCard(doc, mdocTrusts[idx], hpkeDecryptedBadge = false, cardKey = "clear-$idx", claimsVerified = verifiedOk, checkTime = checkTime)
                    }
                    devResp.otherDocuments.forEachIndexed { idx, other ->
                        renderOtherDocCard(other, otherStates[idx], hpkeDecryptedBadge = false, cardKey = "other-$idx", claimsVerified = verifiedOk, checkTime = checkTime)
                    }
                    devResp.zkDocuments.forEachIndexed { idx, zdoc ->
                        renderZkDocCard(zdoc, zkTrusts[idx], hpkeDecryptedBadge = false, cardKey = "zk-$idx", claimsVerified = verifiedOk, checkTime = checkTime)
                    }
                    devResp.encryptedDocuments.forEachIndexed { idx, encDoc ->
                        val decState = encStates[idx]
                        div {
                            key = "enc-$idx"
                            css {
                                background = Color("#1e1b4b")
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                                borderRadius = 12.px
                                padding = 14.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 10.px
                            }
                            div {
                                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
                                h4 {
                                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.AMBER_400) }
                                    +"EncryptedDocuments Block #$idx (docRequestIds=${encDoc.docRequestIds.joinToString(", ")})"
                                }
                                span {
                                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_300) }
                                    +"Ciphertext: ${encDoc.ciphertext.size} bytes"
                                }
                            }

                            when {
                                decState?.plaintext != null -> {
                                    val blockClaimsVerified = verifiedOk && decState.error == null
                                    decState.plaintext.documents.forEachIndexed { j, doc ->
                                        renderMdocCard(doc, decState.mdocTrusts.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-doc-$j", claimsVerified = blockClaimsVerified, checkTime = checkTime)
                                    }
                                    decState.plaintext.otherDocuments.forEachIndexed { j, other ->
                                        renderOtherDocCard(other, decState.otherStates.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-other-$j", claimsVerified = blockClaimsVerified, checkTime = checkTime)
                                    }
                                    decState.plaintext.zkDocuments.forEachIndexed { j, zdoc ->
                                        renderZkDocCard(zdoc, decState.zkTrusts.getOrNull(j), hpkeDecryptedBadge = true, cardKey = "enc-$idx-zk-$j", claimsVerified = blockClaimsVerified, checkTime = checkTime)
                                    }
                                }
                                else -> {
                                    if (decState?.error != null) {
                                        div {
                                            css { fontSize = 12.px; color = Color("#fecaca") }
                                            +"Decryption Error: ${decState.error}"
                                        }
                                    } else {
                                        p {
                                            css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                                            +"Provide the EC (P-256, P-384, or P-521) recipient private key (PEM / JWK / COSE Key) to decrypt this EncryptedDocuments payload:"
                                        }
                                    }
                                    textarea {
                                        placeholder = "Paste EC P-256/P-384/P-521 recipient private key (PEM / JWK / COSE Key)..."
                                        value = manualKeyInputs[idx] ?: ""
                                        onChange = { manualKeyInputs = manualKeyInputs + (idx to it.target.value) }
                                        rows = 3
                                        css {
                                            width = 100.pct
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 8.px
                                            padding = 8.px
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                            resize = Resize.vertical
                                        }
                                    }
                                    input {
                                        type = "text".unsafeCast<InputType>()
                                        placeholder = "Optional docResponseEncryption nonce hex override (if omitted, uses request nonce)"
                                        value = manualNonceInputs[idx] ?: ""
                                        onChange = { manualNonceInputs = manualNonceInputs + (idx to it.target.value) }
                                        css {
                                            width = 100.pct
                                            background = Color(VerifierColors.SLATE_950)
                                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                            borderRadius = 6.px
                                            padding = Padding(6.px, 10.px)
                                            color = Color(VerifierColors.SLATE_100)
                                            fontFamily = FontFamily.monospace
                                            fontSize = 11.px
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; justifyContent = JustifyContent.flexEnd }
                                        button {
                                            css {
                                                padding = Padding(6.px, 14.px)
                                                borderRadius = 8.px
                                                border = None.none
                                                background = Color(VerifierColors.AMBER_500)
                                                color = Color("#0f172a")
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                            }
                                            onClick = {
                                                val gen = evalGenRef.current
                                                val keyRaw = manualKeyInputs[idx] ?: ""
                                                val reqId = encDoc.docRequestIds.firstOrNull()
                                                mainScope.launch {
                                                    var parsed: EcPrivateKey? = null
                                                    try {
                                                        val candidate = parsePrivateKeyFromInput(keyRaw) as? EcPrivateKey
                                                            ?: throw IllegalArgumentException("HPKE docResponseEncryption requires an EC P-256, P-384, or P-521 private key")
                                                        parsed = candidate
                                                        val reqEnc = reqId?.let {
                                                            res.deviceRequest?.docRequests?.getOrNull(it)?.docRequestInfo?.docResponseEncryption
                                                        }
                                                        val overrideNonce = manualNonceInputs[idx]?.trim() ?: ""
                                                        val parseNonceOrThrow = { hexStr: String ->
                                                            hexStr.fromHex().also { bytes ->
                                                                require(bytes.size >= 16) {
                                                                    "Response encryption nonce must be at least 16 bytes (${bytes.size} given)"
                                                                }
                                                            }
                                                        }
                                                        val encParams = when {
                                                            reqEnc != null && overrideNonce.isNotEmpty() ->
                                                                org.multipaz.mdoc.request.EncryptionParameters.fromValues(
                                                                    recipientPublicKey = reqEnc.recipientPublicKey,
                                                                    recipientCertificates = reqEnc.recipientCertificates,
                                                                    nonce = parseNonceOrThrow(overrideNonce),
                                                                    matchSameDocuments = reqEnc.matchSameDocuments,
                                                                    otherInfo = reqEnc.otherInfo,
                                                                )
                                                            reqEnc != null -> reqEnc
                                                            overrideNonce.isNotEmpty() ->
                                                                org.multipaz.mdoc.request.EncryptionParameters.fromValues(
                                                                    recipientPublicKey = candidate.publicKey,
                                                                    recipientCertificates = emptyList(),
                                                                    nonce = parseNonceOrThrow(overrideNonce),
                                                                )
                                                            else -> {
                                                                if (evalGenRef.current == gen) {
                                                                    encStates = encStates + (
                                                                        idx to DecryptedEncState(
                                                                            error = "Missing request EncryptionParameters; provide nonce hex above to construct parameters."
                                                                        )
                                                                    )
                                                                }
                                                                return@launch
                                                            }
                                                        }
                                                        val sessionTranscript = res.sessionTranscript
                                                            ?: throw IllegalStateException(
                                                                "Missing sessionTranscript for manual decryption verification"
                                                            )
                                                        val existingBlocks =
                                                            currentOverride?.decryptedBlocks ?: res.decryptedEncryptedBlocks
                                                        val (newOutcome, updatedEval) = reevaluateAfterManualBlockDecryption(
                                                            devResp = devResp,
                                                            sessionTranscript = sessionTranscript,
                                                            deviceRequest = res.deviceRequest,
                                                            documentTypeRepository = props.docTypeRepo,
                                                            blockIdx = idx,
                                                            recipientPrivateKey = candidate,
                                                            encryptionParameters = encParams,
                                                            existingDecryptedBlocks = existingBlocks,
                                                            coreVerifyError = res.coreVerifyError,
                                                            hasZkVerifyFailure = res.hasZkVerifyFailure,
                                                            trustManager = props.runtime?.trustManager,
                                                            trustEntriesCount = if (props.hasTrustedIssuers) 1 else 0,
                                                            atTime = checkTime,
                                                        )
                                                        if (evalGenRef.current == gen) {
                                                            if (newOutcome.error == null) {
                                                                overrideVerification = updatedEval
                                                            } else {
                                                                encStates = encStates + (
                                                                    idx to DecryptedEncState(error = newOutcome.error)
                                                                )
                                                            }
                                                        }
                                                    } catch (e: CancellationException) {
                                                        throw e
                                                    } catch (e: Error) {
                                                        throw e
                                                    } catch (e: Throwable) {
                                                        if (evalGenRef.current == gen) {
                                                            encStates = encStates + (idx to DecryptedEncState(error = e.message ?: e.toString()))
                                                        }
                                                    } finally {
                                                        try {
                                                            parsed?.close()
                                                        } catch (_: Throwable) {
                                                        }
                                                        if (evalGenRef.current == gen) {
                                                            manualKeyInputs = manualKeyInputs - idx
                                                        }
                                                    }
                                                }
                                            }
                                            +"Decrypt EncryptedDocuments"
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (devResp.documentErrors.isNotEmpty()) {
                        div {
                            css {
                                background = Color("#450a0a")
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                                borderRadius = 10.px
                                padding = 12.px
                            }
                            div {
                                css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#fecaca") }
                                +"documentErrors (${devResp.documentErrors.size})"
                            }
                            devResp.documentErrors.forEachIndexed { idx, errMap ->
                                div {
                                    key = "docerr-$idx"
                                    css { fontSize = 11.px; fontFamily = FontFamily.monospace; color = Color("#fecaca"); marginTop = 4.px }
                                    +"[$idx] $errMap"
                                }
                            }
                        }
                    }
                }
            }

            ResultViewTab.RAW_CDN -> {
                if (res.rawResponseHex.isNotEmpty()) {
                    val cdnText = try {
                        Cdn.encode(Cbor.decode(res.rawResponseHex.fromHex()), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render DeviceResponse CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"DeviceResponse CBOR Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = cdnText
                        maxHeight = 420.px
                    }
                }
                if (res.rawSessionTranscriptHex.isNotEmpty()) {
                    val stText = try {
                        Cdn.encode(Cbor.decode(res.rawSessionTranscriptHex.fromHex()), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render SessionTranscript CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"SessionTranscript CBOR Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = stText
                        maxHeight = 240.px
                    }
                }
                if (res.rawRequestHex.isNotEmpty()) {
                    val reqText = try {
                        Cdn.encode(Cbor.decode(res.rawRequestHex.fromHex()), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render DeviceRequest CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"DeviceRequest CBOR Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = reqText
                        maxHeight = 280.px
                    }
                }
                if (
                    res.readerEngagementUri.contains("://") ||
                    res.readerEngagementUri.startsWith(ReaderEngagement.QR_URI_PREFIX) ||
                    res.readerEngagementUri.startsWith(DeviceEngagement.QR_URI_PREFIX)
                ) {
                    val isDeviceQr = res.transport == VerifierTransport.PROXIMITY_BLE_DEVICE_QR
                    val diagTitle = if (isDeviceQr) "DeviceEngagement CBOR" else "ReaderEngagement CBOR"
                    val reText = try {
                        val b64Payload = when {
                            res.readerEngagementUri.contains("://") ->
                                res.readerEngagementUri.substringAfter("://")
                            res.readerEngagementUri.startsWith(ReaderEngagement.QR_URI_PREFIX) ->
                                res.readerEngagementUri.removePrefix(ReaderEngagement.QR_URI_PREFIX)
                            else -> res.readerEngagementUri.removePrefix(DeviceEngagement.QR_URI_PREFIX)
                        }
                        val rawBytes = b64Payload.fromBase64Url()
                        Cdn.encode(Cbor.decode(rawBytes), CdnGeneratorOptions.Pretty)
                    } catch (e: Throwable) {
                        "Failed to render $diagTitle CDN: ${e.message}"
                    }
                    h4 { css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }; +"$diagTitle Diagnostic" }
                    CborDiagnosticViewer {
                        diagText = reText
                        maxHeight = 240.px
                    }
                }
                renderRevocationArtifactsDiagnosticSection(
                    collection = collectRevocationDisplayCollection(),
                    onOpenX509Inspector = props.onOpenX509Inspector,
                )
            }

            ResultViewTab.ARTIFACTS -> {
                div {
                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                    if (res.rawResponseHex.isNotEmpty()) {
                        button {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = {
                                val hex = res.rawResponseHex
                                window.localStorage.setItem("pending_mdoc_hex", hex)
                                lastPendingMdocHexRef.current = hex
                                pendingMdocCleanupTimerRef.current?.let { window.clearTimeout(it) }
                                pendingMdocCleanupTimerRef.current = window.setTimeout(
                                    {
                                        if (window.localStorage.getItem("pending_mdoc_hex") == hex) {
                                            window.localStorage.removeItem("pending_mdoc_hex")
                                        }
                                        if (lastPendingMdocHexRef.current == hex) {
                                            lastPendingMdocHexRef.current = null
                                        }
                                        pendingMdocCleanupTimerRef.current = null
                                    },
                                    15_000,
                                )
                                props.onOpenInParser("/mdocDeviceResponse")
                            }
                            +"Open in DeviceResponse Parser ↗"
                        }
                    }
                    if (res.rawRequestHex.isNotEmpty()) {
                        button {
                            css {
                                padding = Padding(6.px, 12.px)
                                borderRadius = 8.px
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                background = Color(VerifierColors.SLATE_800)
                                color = Color(VerifierColors.SKY_400)
                                fontSize = 12.px
                                fontWeight = FontWeight.bold
                                cursor = Cursor.pointer
                            }
                            onClick = { props.onOpenInParser("/mdocDeviceRequest#${res.rawRequestHex}") }
                            +"Open in DeviceRequest Parser ↗"
                        }
                    }
                }

                val engagementUriLabel = when (res.transport) {
                    VerifierTransport.PROXIMITY_BLE_READER_QR -> "Proximity Reader QR URI"
                    VerifierTransport.PROXIMITY_BLE_DEVICE_QR -> "Proximity Device QR URI"
                    else -> "Annex A ReaderEngagement URI"
                }
                listOf(
                    "DeviceResponse CBOR Hex" to res.rawResponseHex,
                    "DeviceRequest CBOR Hex" to res.rawRequestHex,
                    "SessionTranscript CBOR Hex" to res.rawSessionTranscriptHex,
                    "EncryptionInfo CBOR Hex" to res.rawEncryptionInfoHex,
                    "W3C DC API Request JSON" to res.rawW3cJson,
                    engagementUriLabel to res.readerEngagementUri,
                ).filter { it.second.isNotEmpty() }.forEach { (labelText, valueText) ->
                    div {
                        key = labelText
                        div {
                            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_300); marginBottom = 4.px }
                            +labelText
                        }
                        pre {
                            css {
                                background = Color(VerifierColors.SLATE_950)
                                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                                borderRadius = 8.px
                                padding = 10.px
                                fontFamily = FontFamily.monospace
                                fontSize = 11.px
                                color = Color(VerifierColors.SLATE_100)
                                wordBreak = WordBreak.breakAll
                                whiteSpace = web.cssom.WhiteSpace.preWrap
                                maxHeight = 160.px
                                overflowY = "auto".unsafeCast<Overflow>()
                            }
                            +valueText
                        }
                    }
                }
                renderRevocationArtifactsRawSection(
                    collection = collectRevocationDisplayCollection(),
                    copiedKey = copiedArtifactKey,
                    onCopy = { keyId, value ->
                        try {
                            window.navigator.clipboard.writeText(value)
                        } catch (_: Throwable) {
                            // Headless DOM environments without Clipboard API ignore copy failures.
                        }
                        copiedArtifactKey = keyId
                        copiedArtifactTimerRef.current?.let { window.clearTimeout(it) }
                        copiedArtifactTimerRef.current = window.setTimeout({
                            copiedArtifactKey = null
                            copiedArtifactTimerRef.current = null
                        }, 1500)
                    },
                    onOpenInspector = props.onOpenInParser,
                    onOpenX509Inspector = props.onOpenX509Inspector,
                )
            }
        }
    }
}
