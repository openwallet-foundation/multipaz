@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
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
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborArray
import org.multipaz.certifiedkeys.CertifiedKey
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.transport.DEFAULT_WEB_BLE_MAX_WRITE_SIZE
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.tools.frontend.ShortLinkModalComponent
import org.multipaz.tools.frontend.getUrlHashPayload
import org.multipaz.tools.frontend.mainScope
import org.multipaz.trustmanagement.TrustEntry
import org.multipaz.util.UUID
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.verification.MdocApiDcResponse
import org.multipaz.verification.VerificationUtil
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useEffectOnce
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontWeight
import web.cssom.GridTemplateColumns
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.Padding
import web.cssom.pct
import web.cssom.px
import kotlin.js.JSON
import kotlin.js.Promise
import kotlin.random.Random
import kotlin.time.Clock

val Iso180135VerifierComponent: FC<Props> = FC {
    val docTypeRepo = react.useMemo(emptyArray<Any?>()) { createVerifierDocTypeRepository() }
    val multiDocRequests: List<MultiDocumentCannedRequest> = react.useMemo(emptyArray<Any?>()) {
        getAllMultiDocumentCannedRequests()
    }
    val longfellowCircuits = react.useMemo(emptyArray<Any?>()) { getDefaultLongfellowCircuits() }

    var runtime by useState<VerifierRuntime?>(null)
    var serverRoots by useState<List<ReaderRootSummaryDto>>(emptyList())
    var poolStatuses by useState<List<BuiltInPoolStatus>>(emptyList())
    var trustEntries by useState<List<TrustEntry>>(emptyList())
    var trustEntriesVersion by useState(0)
    var logEntries by useState<List<VerifierTransactionLogEntry>>(emptyList())
    var selectedLogId by useState<String?>(null)

    var importedKeys by useState<List<ImportedReaderKey>>(emptyList())
    var ephemeralKeys by useState<List<EphemeralReaderKey>>(emptyList())
    var previewPlaceholderKey by useState<AsymmetricKey.X509CertifiedExplicit?>(null)

    var step by useState(VerifierStep.SELECT_REQUEST)
    var config by useState {
        val firstDoc = docTypeRepo.documentTypes.firstOrNull {
            it.mdocDocumentType?.docType == "org.iso.18013.5.1.mDL"
        } ?: docTypeRepo.documentTypes.firstOrNull()
        val firstReq = firstDoc?.cannedRequests?.firstOrNull()
        if (firstReq != null) {
            configFromSingleCannedRequest(
                title = "${firstDoc.displayName}: ${firstReq.displayName}",
                canned = firstReq,
                format = if (firstReq.mdocRequest != null) "mdoc" else "vc",
                defaultKeyRef = KeyRefs.BUILTIN_P384,
                docTypeRepo = docTypeRepo,
                zkSystemSpecs = longfellowCircuits,
            )
        } else {
            DeviceRequestConfig(
                title = "mDL Custom Request",
                docRequests = listOf(DocRequestConfig(docType = "org.iso.18013.5.1.mDL")),
            )
        }
    }

    var transport by useState(VerifierTransport.ANNEX_C)
    var origin by useState { window.location.origin }
    var nonceHex by useState { Random.nextBytes(32).toHex() }
    var hpkePrivateKey by useState<EcPrivateKey?>(null)
    var annexAScheme by useState("mdoc")
    var bleMaxWriteSize by useState(DEFAULT_WEB_BLE_MAX_WRITE_SIZE)
    var sessionEncryptionCurve by useState(EcCurve.P256)
    val previewSessionKeysRef = useRef(mutableMapOf<EcCurve, EcPrivateKey>())

    // Live preview outputs
    var previewDeviceRequest by useState<DataItem?>(null)
    var previewW3cJson by useState("")
    var previewDevReqHex by useState("")
    var previewReaderEngagement by useState<DataItem?>(null)
    var previewReaderEngagementHex by useState("")
    var previewVersion by useState("1.1")
    var previewSignatures by useState<List<String>>(emptyList())
    var previewPlaceholderUsed by useState(false)
    var buildError by useState("")

    // Live invocation & results
    var isInvoking by useState(false)
    var invokeError by useState("")
    var currentResult by useState<VerifierResponseResult?>(null)
    var poolErrors by useState<Map<String, String>>(emptyMap())

    // Modals
    var showKeysModal by useState(false)
    var showTrustedIssuersModal by useState(false)
    var showAnnexAModal by useState(false)
    var showProximityBleModal by useState(false)
    var showProximityBleDeviceQrModal by useState(false)
    var showShortLinkModal by useState(false)
    var shortLinkTargetPath by useState("/verifier")

    suspend fun refreshRuntimeState(
        rt: VerifierRuntime,
        roots: List<ReaderRootSummaryDto>,
        errors: Map<String, String> = poolErrors,
    ) {
        poolStatuses = rt.getPoolStatuses(roots, errors)
        trustEntries = rt.trustManager.getEntries()
        trustEntriesVersion += 1
        logEntries = rt.loadTransactionLog()
    }

    // Initialize runtime, HPKE key, placeholder key, reader roots, and URL hash auto-load
    useEffectOnce {
        mainScope.launch {
            val freshHpke = try {
                Crypto.createEcPrivateKey(EcCurve.P256)
            } catch (_: Throwable) {
                null
            }
            hpkePrivateKey = freshHpke

            val placeholder = try {
                val gen = generateSelfSignedReaderKey(
                    id = "preview-placeholder",
                    label = "Preview Placeholder (Self-Signed)",
                    algorithm = Algorithm.ESP256,
                    subjectCn = "Multipaz Preview Placeholder",
                    autoRotate = false,
                )
                AsymmetricKey.X509CertifiedExplicit(
                    certChain = gen.certChain,
                    privateKey = gen.privateKey,
                    algorithm = gen.algorithm,
                )
            } catch (_: Throwable) {
                null
            }
            previewPlaceholderKey = placeholder

            val rt = VerifierRuntime.initialize()

            val roots = try {
                VerifierRuntime.fetchServerReaderRoots()
            } catch (_: Throwable) {
                emptyList()
            }
            serverRoots = roots
            refreshRuntimeState(rt, roots)
            runtime = rt

            // Parse deep-linked template or raw DeviceRequest from URL fragment
            val hashPayload = getUrlHashPayload()
            if (hashPayload.isNotEmpty()) {
                try {
                    if (hashPayload.startsWith("template=")) {
                        val b64 = hashPayload.removePrefix("template=")
                        val jsonStr = b64.fromBase64Url().decodeToString()
                        config = deviceRequestConfigFromJsonString(jsonStr)
                        step = VerifierStep.CONFIGURE_REQUEST
                    } else {
                        val parsedDevReq = parseEncodedDeviceRequestInput(hashPayload)
                        config = configFromDeviceRequest(parsedDevReq, "Imported DeviceRequest", docTypeRepo)
                        step = VerifierStep.CONFIGURE_REQUEST
                    }
                } catch (_: Throwable) {
                    // Ignore non-template URL hashes safely
                }
            }
        }
    }

    suspend fun resolveSigningKey(
        keyRef: String,
        allowPlaceholder: Boolean,
        pendingBuiltIns: MutableList<Pair<String, CertifiedKey>>?,
        usedEphemerals: MutableSet<String>?,
    ): Pair<AsymmetricKey.X509Compatible, Boolean> {
        val rt = runtime
        when {
            keyRef.startsWith("builtin:") -> {
                val profileId = keyRef.removePrefix("builtin:")
                if (rt != null) {
                    try {
                        val (asym, certKey) = rt.getBuiltInCertifiedKey(profileId)
                        pendingBuiltIns?.add(profileId to certKey)
                        return asym to false
                    } catch (e: Throwable) {
                        if (!allowPlaceholder) throw e
                    }
                } else if (!allowPlaceholder) {
                    throw IllegalStateException("Verifier runtime not initialized yet")
                }
            }
            keyRef.startsWith("imported:") -> {
                val id = keyRef.removePrefix("imported:")
                val found = importedKeys.find { it.id == id }
                if (found != null) {
                    return AsymmetricKey.X509CertifiedExplicit(
                        certChain = found.certChain,
                        privateKey = found.privateKey,
                    ) to false
                }
                if (!allowPlaceholder) {
                    throw IllegalStateException("Selected imported key '$keyRef' is no longer present")
                }
            }
            keyRef.startsWith("auto:") -> {
                val id = keyRef.removePrefix("auto:")
                val found = ephemeralKeys.find { it.id == id }
                if (found != null) {
                    usedEphemerals?.add(found.id)
                    return AsymmetricKey.X509CertifiedExplicit(
                        certChain = found.certChain,
                        privateKey = found.privateKey,
                        algorithm = found.algorithm,
                    ) to false
                }
                if (!allowPlaceholder) {
                    throw IllegalStateException("Selected single-use key '$keyRef' is no longer present")
                }
            }
            else -> if (!allowPlaceholder) {
                throw IllegalArgumentException("Unknown signing key reference: $keyRef")
            }
        }

        val ph = previewPlaceholderKey
            ?: throw IllegalStateException("Preview signing key placeholder is unavailable")
        return ph to true
    }

    suspend fun computeAnnexCSessionContext(
        encKey: EcPrivateKey,
        rawNonceHex: String,
        effectiveOrigin: String,
    ): Triple<DataItem, DataItem, String> {
        val nonceBytes = rawNonceHex.trim().fromHex()
        require(nonceBytes.isNotEmpty()) { "Nonce cannot be blank" }
        val encryptionInfo = buildCborArray {
            add("dcapi")
            addCborMap {
                put("nonce", nonceBytes)
                put("recipientPublicKey", encKey.publicKey.toCoseKey().toDataItem())
            }
        }
        val b64EncInfo = Cbor.encode(encryptionInfo).toBase64Url()
        val dcapiInfoDigest = Crypto.digest(
            Algorithm.SHA256,
            Cbor.encode(
                buildCborArray {
                    add(b64EncInfo)
                    add(effectiveOrigin)
                }
            ),
        )
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray {
                add("dcapi")
                add(dcapiInfoDigest)
            }
        }
        return Triple(encryptionInfo, sessionTranscript, b64EncInfo)
    }

    suspend fun getPreviewSessionKey(curve: EcCurve): EcPrivateKey {
        val map = previewSessionKeysRef.current ?: return Crypto.createEcPrivateKey(curve)
        return map[curve] ?: Crypto.createEcPrivateKey(curve).also { map[curve] = it }
    }

    // Live Preview Builder (re-runs whenever config or transport parameters change)
    useEffectWithCleanup(
        config,
        transport,
        origin,
        nonceHex,
        hpkePrivateKey,
        sessionEncryptionCurve,
        importedKeys,
        ephemeralKeys,
        runtime,
        previewPlaceholderKey,
    ) {
        if (config.docRequests.isEmpty()) {
            previewDeviceRequest = null
            previewW3cJson = ""
            previewDevReqHex = ""
            previewReaderEngagement = null
            previewReaderEngagementHex = ""
            previewSignatures = emptyList()
            previewPlaceholderUsed = false
            buildError = ""
            return@useEffectWithCleanup
        }

        var cancelled = false
        val job = mainScope.launch {
            try {
                val (transcript, b64EncInfo, sampleRePair) = when (transport) {
                    VerifierTransport.ANNEX_C -> {
                        val key = hpkePrivateKey ?: Crypto.createEcPrivateKey(EcCurve.P256).also {
                            if (!cancelled) hpkePrivateKey = it
                        }
                        val ctx = computeAnnexCSessionContext(key, nonceHex, origin)
                        Triple(ctx.second, ctx.third, null to "")
                    }
                    VerifierTransport.ANNEX_A -> {
                        val key = getPreviewSessionKey(sessionEncryptionCurve)
                        val sampleEngagement = buildReaderEngagement(eReaderKey = key.publicKey) {
                            addConnectionMethod(
                                MdocConnectionMethod.Http(uri = "${window.location.origin}/api/annex-a/s/<session-id>")
                            )
                        }
                        val reItem = sampleEngagement.toDataItem()
                        val reHex = Cbor.encode(reItem).toHex()
                        val synthetic = buildCborArray {
                            add(Simple.NULL)
                            add(Simple.NULL)
                            add("annex-a-preview")
                        }
                        Triple(synthetic, "", reItem to reHex)
                    }
                    VerifierTransport.PROXIMITY_BLE_READER_QR -> {
                        val key = getPreviewSessionKey(sessionEncryptionCurve)
                        val sampleUuid = UUID.fromString("00000000-0000-4000-8000-000000000000")
                        val sampleEngagement = buildReaderEngagement(
                            eReaderKey = key.publicKey,
                            version = "1.1",
                        ) {
                            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = sampleUuid))
                        }
                        val reItem = sampleEngagement.toDataItem(MdocEngagementType.READER_QR)
                        val reHex = Cbor.encode(reItem).toHex()
                        val synthetic = buildCborArray {
                            add(Simple.NULL)
                            add(Simple.NULL)
                            add("ble-reader-qr-preview")
                        }
                        Triple(synthetic, "", reItem to reHex)
                    }
                    VerifierTransport.PROXIMITY_BLE_DEVICE_QR -> {
                        val synthetic = buildCborArray {
                            add(Simple.NULL)
                            add(Simple.NULL)
                            add(Simple.NULL)
                        }
                        Triple(synthetic, "", null to "")
                    }
                }

                val built = buildSignedDeviceRequest(
                    config = config,
                    sessionTranscript = transcript,
                    allZkSpecs = longfellowCircuits,
                    resolveSigningKey = { keyRef ->
                        resolveSigningKey(
                            keyRef = keyRef,
                            allowPlaceholder = true,
                            pendingBuiltIns = null,
                            usedEphemerals = null,
                        )
                    },
                )
                if (cancelled) return@launch

                val devReqItem = built.deviceRequest.toDataItem()
                val devReqBytes = Cbor.encode(devReqItem)
                val b64DevReq = devReqBytes.toBase64Url()
                val nextW3cJson = if (transport == VerifierTransport.ANNEX_C) {
                    val w3cObj = buildJsonObject {
                        putJsonObject("digital") {
                            putJsonArray("requests") {
                                addJsonObject {
                                    put("protocol", "org-iso-mdoc")
                                    putJsonObject("data") {
                                        put("deviceRequest", b64DevReq)
                                        put("encryptionInfo", b64EncInfo)
                                    }
                                }
                            }
                        }
                    }
                    Json { prettyPrint = true }.encodeToString(JsonObject.serializer(), w3cObj)
                } else {
                    ""
                }

                buildError = ""
                previewDeviceRequest = devReqItem
                previewDevReqHex = devReqBytes.toHex()
                previewReaderEngagement = sampleRePair.first
                previewReaderEngagementHex = sampleRePair.second
                previewVersion = built.deviceRequest.version
                previewSignatures = extractReaderAuthAlgorithms(built.deviceRequest)
                previewPlaceholderUsed = built.previewPlaceholderUsed
                previewW3cJson = nextW3cJson

                // Refresh pool status badges in case preview populated an IndexedDB pool lazily
                val rt = runtime
                if (rt != null) {
                    val updatedStatuses = rt.getPoolStatuses(serverRoots, poolErrors)
                    if (!cancelled) {
                        poolStatuses = updatedStatuses
                    }
                }
            } catch (e: Throwable) {
                if (cancelled) return@launch
                buildError = e.message ?: e.toString()
                previewDeviceRequest = null
                previewW3cJson = ""
                previewDevReqHex = ""
                previewReaderEngagement = null
                previewReaderEngagementHex = ""
                previewSignatures = emptyList()
            }
        }
        onCleanup {
            cancelled = true
            job.cancel()
        }
    }

    suspend fun evaluateIssuerTrustSummary(res: VerifierResponseResult): String {
        val rt = runtime ?: return ""
        if (trustEntries.isEmpty()) return "No Trusted Issuers"
        val devResp = res.deviceResponse ?: return ""
        val clearDocs = try {
            devResp.documents
        } catch (_: Throwable) {
            emptyList()
        }
        var trustedCount = 0
        var totalChecked = 0
        for (doc in clearDocs) {
            totalChecked++
            val t = try {
                rt.trustManager.verify(chain = doc.issuerCertChain.certificates, docType = doc.docType)
            } catch (_: Throwable) {
                null
            }
            if (t?.isTrusted == true) trustedCount++
        }
        for (other in devResp.otherDocuments) {
            if (other.docFormat == "dc+sd-jwt") {
                try {
                    val str = other.decompressData().decodeToString()
                    val sdJwt = if (str.endsWith("~")) {
                        SdJwt.fromCompactSerialization(str)
                    } else {
                        SdJwtKb.fromCompactSerialization(str).sdJwt
                    }
                    sdJwt.x5c?.let { chain ->
                        totalChecked++
                        if (rt.trustManager.verify(chain = chain.certificates).isTrusted) trustedCount++
                    }
                } catch (_: Throwable) {
                }
            }
        }
        for (zdoc in devResp.zkDocuments) {
            zdoc.documentData.msoX5chain?.let { chain ->
                totalChecked++
                val t = try {
                    rt.trustManager.verify(chain = chain.certificates, docType = zdoc.documentData.docType)
                } catch (_: Throwable) {
                    null
                }
                if (t?.isTrusted == true) trustedCount++
            }
        }
        return when {
            totalChecked == 0 -> ""
            trustedCount == totalChecked -> "Issuer Trusted"
            trustedCount == 0 -> "Issuer Untrusted"
            else -> "Partial Trust ($trustedCount/$totalChecked)"
        }
    }

    suspend fun rotateAutoEphemeralKeys(usedIds: Set<String>) {
        if (usedIds.isEmpty()) return
        val updated = ephemeralKeys.map { ek ->
            if (ek.id in usedIds && ek.autoRotate) {
                try {
                    generateSelfSignedReaderKey(
                        id = ek.id,
                        label = ek.label,
                        algorithm = ek.algorithm,
                        subjectCn = ek.certChain.certificates.firstOrNull()?.subject?.commonName
                            ?: "Multipaz Single-Use Reader",
                        autoRotate = true,
                    )
                } catch (_: Throwable) {
                    ek
                }
            } else {
                ek
            }
        }
        ephemeralKeys = updated
    }

    suspend fun recordResultAndNavigate(res: VerifierResponseResult) {
        currentResult = res
        step = VerifierStep.RESULTS
        val rt = runtime ?: return
        val trustSummary = evaluateIssuerTrustSummary(res)
        val devResp = res.deviceResponse
        val docTypes = devResp?.let { dr ->
            val clear = try {
                dr.documents.map { it.docType }
            } catch (_: Throwable) {
                emptyList()
            }
            val zk = dr.zkDocuments.map { it.documentData.docType }
            val other = dr.otherDocuments.map { it.docFormat }
            (clear + zk + other).distinct()
        } ?: config.docRequests.map { it.docType }.distinct()

        val logEntry = VerifierTransactionLogEntry(
            id = newUiId("txlog"),
            timestampEpochMs = res.timestampEpochMs,
            transport = res.transport.id,
            title = res.title,
            docTypes = docTypes,
            status = if (res.transportError.isEmpty() && res.deviceResponse != null) "success" else "error",
            verificationPassed = res.transportError.isEmpty() && res.verificationError.isEmpty() && res.deviceResponse != null,
            verificationError = res.verificationError,
            issuerTrustSummary = trustSummary,
            errorMessage = res.transportError,
            requestHex = res.rawRequestHex,
            responseHex = res.rawResponseHex,
            sessionTranscriptHex = res.rawSessionTranscriptHex,
            encryptionInfoHex = res.rawEncryptionInfoHex,
            w3cJson = res.rawW3cJson,
            readerEngagementUri = res.readerEngagementUri,
            requestConfigJson = deviceRequestConfigToJsonString(config),
        )
        logEntries = rt.appendTransactionLog(logEntry)
        selectedLogId = logEntry.id
    }

    suspend fun handleAnnexCResponseJson(
        responseObj: JsonObject,
        hpkeKey: EcPrivateKey,
        rawNonceHex: String,
        effectiveOrigin: String,
        builtDevReq: DeviceRequest,
        docEncryptionKeys: Map<Int, EcPrivateKey>,
        rawReqHex: String,
        rawEncInfoHex: String,
        w3cJson: String,
    ) {
        val nonceBytes = rawNonceHex.trim().fromHex()
        val dcResponse = VerificationUtil.decryptDcResponse(
            response = responseObj,
            nonce = ByteString(nonceBytes),
            origin = effectiveOrigin,
            responseEncryptionKey = AsymmetricKey.anonymous(hpkeKey),
        )
        if (dcResponse !is MdocApiDcResponse) {
            throw IllegalStateException("Expected MdocApiDcResponse for org-iso-mdoc protocol")
        }
        val rawRespBytes = Cbor.encode(dcResponse.deviceResponse)
        val rawTranscriptBytes = Cbor.encode(dcResponse.sessionTranscript)
        val devRespObj = DeviceResponse.fromDataItem(dcResponse.deviceResponse)

        var verErr = ""
        try {
            devRespObj.verify(
                sessionTranscript = dcResponse.sessionTranscript,
                deviceRequest = builtDevReq,
                documentTypeRepository = docTypeRepo,
            )
        } catch (e: Throwable) {
            verErr = e.message ?: e.toString()
        }

        val res = VerifierResponseResult(
            transport = VerifierTransport.ANNEX_C,
            timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
            title = config.title,
            deviceResponse = devRespObj,
            deviceRequest = builtDevReq,
            sessionTranscript = dcResponse.sessionTranscript,
            eReaderKey = hpkeKey,
            docEncryptionKeys = docEncryptionKeys,
            verificationError = verErr,
            transportError = "",
            rawRequestHex = rawReqHex,
            rawResponseHex = rawRespBytes.toHex(),
            rawSessionTranscriptHex = rawTranscriptBytes.toHex(),
            rawEncryptionInfoHex = rawEncInfoHex,
            rawW3cJson = w3cJson,
            readerEngagementUri = "",
        )
        recordResultAndNavigate(res)
    }

    fun handleInvokeAnnexC() {
        mainScope.launch {
            isInvoking = true
            invokeError = ""
            try {
                val navCreds = window.navigator.asDynamic().credentials
                if (navCreds == null || navCreds.get == null) {
                    error("Digital Credentials API (navigator.credentials.get) is not supported in this browser.")
                }

                val encKey = hpkePrivateKey ?: Crypto.createEcPrivateKey(EcCurve.P256).also { hpkePrivateKey = it }
                val (encryptionInfo, transcript, b64EncInfo) = computeAnnexCSessionContext(encKey, nonceHex, origin)

                val usedBuiltIns = mutableListOf<Pair<String, CertifiedKey>>()
                val usedEphemerals = mutableSetOf<String>()
                val built = buildSignedDeviceRequest(
                    config = config,
                    sessionTranscript = transcript,
                    allZkSpecs = longfellowCircuits,
                    resolveSigningKey = { keyRef ->
                        resolveSigningKey(
                            keyRef = keyRef,
                            allowPlaceholder = false,
                            pendingBuiltIns = usedBuiltIns,
                            usedEphemerals = usedEphemerals,
                        )
                    },
                )
                val devReqBytes = Cbor.encode(built.deviceRequest.toDataItem())
                val encInfoHex = Cbor.encode(encryptionInfo).toHex()
                val w3cObj = buildJsonObject {
                    putJsonObject("digital") {
                        putJsonArray("requests") {
                            addJsonObject {
                                put("protocol", "org-iso-mdoc")
                                putJsonObject("data") {
                                    put("deviceRequest", devReqBytes.toBase64Url())
                                    put("encryptionInfo", b64EncInfo)
                                }
                            }
                        }
                    }
                }
                val w3cJson = Json { prettyPrint = true }.encodeToString(JsonObject.serializer(), w3cObj)
                val reqJsObject = JSON.parse<dynamic>(w3cJson)

                val credResponsePromise = navCreds.get(reqJsObject).unsafeCast<Promise<dynamic>>()

                // Commit certified key consumption & single-use key rotation on live request invocation
                val rt = runtime
                if (rt != null) {
                    usedBuiltIns
                        .distinctBy { (profileId, certKey) -> profileId to certKey.alias }
                        .forEach { (profileId, certKey) ->
                            rt.consumeCertifiedKey(profileId, certKey)
                        }
                    poolStatuses = rt.getPoolStatuses(serverRoots, poolErrors)
                }
                rotateAutoEphemeralKeys(usedEphemerals)

                val credResponseJs = credResponsePromise.await()
                val rawProtocol = credResponseJs.protocol
                val protocolStr = if (rawProtocol != null && rawProtocol != undefined) {
                    rawProtocol.toString()
                } else {
                    "org-iso-mdoc"
                }
                val rawData = credResponseJs.data
                val dataElement = when {
                    rawData == null || rawData == undefined -> buildJsonObject {}
                    js("typeof rawData === 'string'").unsafeCast<Boolean>() -> {
                        val s = rawData.unsafeCast<String>()
                        try {
                            Json.parseToJsonElement(s)
                        } catch (_: Throwable) {
                            buildJsonObject { put("response", s) }
                        }
                    }
                    else -> {
                        try {
                            Json.parseToJsonElement(JSON.stringify(rawData))
                        } catch (_: Throwable) {
                            buildJsonObject {}
                        }
                    }
                }
                val finalDataObj = when {
                    dataElement is JsonObject -> dataElement
                    else -> buildJsonObject { put("response", dataElement.jsonPrimitive.content) }
                }
                val respObj = buildJsonObject {
                    put("protocol", protocolStr)
                    put("data", finalDataObj)
                }

                handleAnnexCResponseJson(
                    responseObj = respObj,
                    hpkeKey = encKey,
                    rawNonceHex = nonceHex,
                    effectiveOrigin = origin,
                    builtDevReq = built.deviceRequest,
                    docEncryptionKeys = built.docEncryptionPrivateKeys,
                    rawReqHex = devReqBytes.toHex(),
                    rawEncInfoHex = encInfoHex,
                    w3cJson = w3cJson,
                )
            } catch (e: Throwable) {
                val msg = e.message ?: e.toString()
                invokeError = msg
            } finally {
                isInvoking = false
            }
        }
    }

    fun handleManualDecryptAnnexC(responseObj: JsonObject) {
        mainScope.launch {
            invokeError = ""
            try {
                val encKey = hpkePrivateKey
                    ?: throw IllegalStateException("No HPKE private key generated yet")
                val (encryptionInfo, transcript, _) = computeAnnexCSessionContext(encKey, nonceHex, origin)
                val built = buildSignedDeviceRequest(
                    config = config,
                    sessionTranscript = transcript,
                    allZkSpecs = longfellowCircuits,
                    resolveSigningKey = { keyRef ->
                        resolveSigningKey(
                            keyRef = keyRef,
                            allowPlaceholder = true,
                            pendingBuiltIns = null,
                            usedEphemerals = null,
                        )
                    },
                )
                handleAnnexCResponseJson(
                    responseObj = responseObj,
                    hpkeKey = encKey,
                    rawNonceHex = nonceHex,
                    effectiveOrigin = origin,
                    builtDevReq = built.deviceRequest,
                    docEncryptionKeys = built.docEncryptionPrivateKeys,
                    rawReqHex = Cbor.encode(built.deviceRequest.toDataItem()).toHex(),
                    rawEncInfoHex = Cbor.encode(encryptionInfo).toHex(),
                    w3cJson = previewW3cJson,
                )
            } catch (e: Throwable) {
                invokeError = "Manual decrypt failed: ${e.message ?: e.toString()}"
            }
        }
    }

    fun openFromTransactionLog(entry: VerifierTransactionLogEntry) {
        selectedLogId = entry.id
        mainScope.launch {
            val parsedReq = try {
                if (entry.requestHex.isNotEmpty()) {
                    DeviceRequest.fromDataItem(Cbor.decode(entry.requestHex.fromHex()))
                } else {
                    null
                }
            } catch (_: Throwable) {
                null
            }
            val parsedTranscript = try {
                if (entry.sessionTranscriptHex.isNotEmpty()) {
                    Cbor.decode(entry.sessionTranscriptHex.fromHex())
                } else {
                    null
                }
            } catch (_: Throwable) {
                null
            }
            val parsedResp = try {
                if (entry.responseHex.isNotEmpty()) {
                    DeviceResponse.fromDataItem(Cbor.decode(entry.responseHex.fromHex()))
                } else {
                    null
                }
            } catch (_: Throwable) {
                null
            }
            var verErr = entry.verificationError
            if (parsedResp != null && parsedTranscript != null) {
                try {
                    parsedResp.verify(
                        sessionTranscript = parsedTranscript,
                        deviceRequest = parsedReq,
                        documentTypeRepository = docTypeRepo,
                    )
                    verErr = ""
                } catch (e: Throwable) {
                    verErr = e.message ?: e.toString()
                }
            }
            currentResult = VerifierResponseResult(
                transport = verifierTransportFromId(entry.transport),
                timestampEpochMs = entry.timestampEpochMs,
                title = entry.title,
                deviceResponse = parsedResp,
                deviceRequest = parsedReq,
                sessionTranscript = parsedTranscript,
                eReaderKey = null,
                docEncryptionKeys = emptyMap(),
                verificationError = verErr,
                transportError = entry.errorMessage,
                rawRequestHex = entry.requestHex,
                rawResponseHex = entry.responseHex,
                rawSessionTranscriptHex = entry.sessionTranscriptHex,
                rawEncryptionInfoHex = entry.encryptionInfoHex,
                rawW3cJson = entry.w3cJson,
                readerEngagementUri = entry.readerEngagementUri,
            )
            step = VerifierStep.RESULTS
        }
    }

    fun openExternalTool(pathWithHash: String) {
        window.open(pathWithHash, "_blank")
    }

    fun openX509Inspector(pem: String) {
        val payload = try {
            parseX509CertChainFromInput(pem).certificates.first().encoded.toByteArray().toBase64Url()
        } catch (_: Throwable) {
            js("encodeURIComponent").unsafeCast<(String) -> String>()(pem.trim())
        }
        openExternalTool("/x509#$payload")
    }

    // Track Pending Annex A & BLE built-ins & ephemerals so reply commits consumption & rotation
    var annexAPendingBuiltIns by useState<List<Pair<String, CertifiedKey>>>(emptyList())
    var annexAPendingEphemerals by useState<Set<String>>(emptySet())
    var blePendingBuiltIns by useState<List<Pair<String, CertifiedKey>>>(emptyList())
    var blePendingEphemerals by useState<Set<String>>(emptySet())

    val totalKeyCount = poolStatuses.count { it.browserSupported } + importedKeys.size + ephemeralKeys.size

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 20.px
        }

        // Top Header + Stepper + Modals Toolbar
        div {
            css {
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 16.px
                padding = 20.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
            }
            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 12.px
                }
                div {
                    h2 {
                        css { fontSize = 24.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                        +"ISO 18013-5 Verifier"
                    }
                    p {
                        css { fontSize = 13.px; color = Color(VerifierColors.SLATE_400); marginTop = 4.px }
                        +"Interactive ISO/IEC 18013-5 DeviceRequest & DeviceResponse verifier over ISO/IEC 18013-7 Annex C (W3C DC API), ISO/IEC 18013-7 Annex A (URI Scheme), and ISO/IEC 18013-5 Proximity BLE (Reader QR & Device QR)."
                    }
                }

                div {
                    css { display = Display.flex; gap = 8.px; flexWrap = FlexWrap.wrap }
                    button {
                        css {
                            padding = Padding(8.px, 14.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SKY_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { showKeysModal = true }
                        +"🔑 Reader Keys ($totalKeyCount)"
                    }
                    button {
                        css {
                            padding = Padding(8.px, 14.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.EMERALD_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { showTrustedIssuersModal = true }
                        +"🛡 Trusted Issuers (${trustEntries.size})"
                    }
                    button {
                        css {
                            padding = Padding(8.px, 14.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(if (step == VerifierStep.RESULTS) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { step = VerifierStep.RESULTS }
                        +"📜 History (${logEntries.size})"
                    }
                }
            }

            // Stepper Bar
            div {
                css {
                    display = Display.flex
                    gap = 8.px
                    flexWrap = FlexWrap.wrap
                    alignItems = AlignItems.center
                }
                listOf(
                    Triple(VerifierStep.SELECT_REQUEST, "1. Select Request", true),
                    Triple(VerifierStep.CONFIGURE_REQUEST, "2. Configure & Preview", true),
                    Triple(VerifierStep.RESULTS, "3. Results & Log", currentResult != null || logEntries.isNotEmpty()),
                ).forEach { (s, label, enabled) ->
                    val active = step == s
                    button {
                        css {
                            padding = Padding(7.px, 14.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700))
                            background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                            color = Color(if (enabled) "#ffffff" else VerifierColors.SLATE_400)
                            fontSize = 12.px
                            fontWeight = FontWeight.bold
                            cursor = if (enabled) Cursor.pointer else Cursor.notAllowed
                        }
                        disabled = !enabled
                        onClick = { step = s }
                        +label
                    }
                }

                if (runtime?.usingEphemeralFallback == true) {
                    span {
                        css {
                            background = Color("#78350f")
                            color = Color(VerifierColors.AMBER_400)
                            padding = Padding(4.px, 10.px)
                            borderRadius = 6.px
                            fontSize = 11.px
                        }
                        +"IndexedDB unavailable — using ephemeral session storage."
                    }
                }
            }
        }

        // Active Step Body
        when (step) {
            VerifierStep.SELECT_REQUEST -> {
                val defaultKey = poolStatuses.firstOrNull { it.browserSupported }?.profileId
                    ?.let { "builtin:$it" } ?: KeyRefs.BUILTIN_P384
                SelectRequestStep {
                    this.docTypeRepo = docTypeRepo
                    this.multiDocRequests = multiDocRequests
                    this.longfellowCircuits = longfellowCircuits
                    this.defaultKeyRef = defaultKey
                    this.onSelectConfig = { selectedConfig ->
                        config = selectedConfig
                        invokeError = ""
                        step = VerifierStep.CONFIGURE_REQUEST
                    }
                }
            }

            VerifierStep.CONFIGURE_REQUEST -> {
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "minmax(0, 1.35fr) minmax(360px, 1fr)".unsafeCast<GridTemplateColumns>()
                        gap = 20.px
                        alignItems = AlignItems.start
                    }
                    RequestWorkbenchStep {
                        this.config = config
                        this.docTypeRepo = docTypeRepo
                        this.longfellowCircuits = longfellowCircuits
                        this.poolStatuses = poolStatuses
                        this.importedKeys = importedKeys
                        this.ephemeralKeys = ephemeralKeys
                        this.onChangeConfig = { updated -> config = updated }
                        this.onBackToSelect = { step = VerifierStep.SELECT_REQUEST }
                        this.onOpenKeysModal = { showKeysModal = true }
                    }
                    RequestPreviewPanel {
                        this.config = config
                        this.transport = transport
                        this.origin = origin
                        this.nonceHex = nonceHex
                        this.hpkePrivateKey = hpkePrivateKey
                        this.annexAScheme = annexAScheme
                        this.bleMaxWriteSize = bleMaxWriteSize
                        this.sessionEncryptionCurve = sessionEncryptionCurve
                        this.previewDeviceRequest = previewDeviceRequest
                        this.previewW3cJson = previewW3cJson
                        this.previewDevReqHex = previewDevReqHex
                        this.previewReaderEngagement = previewReaderEngagement
                        this.previewReaderEngagementHex = previewReaderEngagementHex
                        this.previewVersion = previewVersion
                        this.previewSignatures = previewSignatures
                        this.previewPlaceholderUsed = previewPlaceholderUsed
                        this.buildError = buildError
                        this.isInvoking = isInvoking
                        this.invokeError = invokeError
                        this.onChangeTransport = { transport = it }
                        this.onChangeOrigin = { origin = it }
                        this.onChangeNonceHex = { nonceHex = it }
                        this.onRegenerateNonce = { nonceHex = Random.nextBytes(32).toHex() }
                        this.onRegenerateHpkeKey = {
                            mainScope.launch {
                                hpkePrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
                            }
                        }
                        this.onChangeAnnexAScheme = { annexAScheme = it }
                        this.onChangeBleMaxWriteSize = { bleMaxWriteSize = it }
                        this.onChangeSessionEncryptionCurve = { sessionEncryptionCurve = it }
                        this.onInvokeAnnexC = { handleInvokeAnnexC() }
                        this.onInvokeAnnexA = {
                            invokeError = ""
                            annexAPendingBuiltIns = emptyList()
                            annexAPendingEphemerals = emptySet()
                            showAnnexAModal = true
                        }
                        this.onInvokeProximityBle = {
                            invokeError = ""
                            blePendingBuiltIns = emptyList()
                            blePendingEphemerals = emptySet()
                            showProximityBleModal = true
                        }
                        this.onInvokeProximityBleDeviceQr = {
                            invokeError = ""
                            blePendingBuiltIns = emptyList()
                            blePendingEphemerals = emptySet()
                            showProximityBleDeviceQrModal = true
                        }
                        this.onManualDecryptAnnexC = { respObj -> handleManualDecryptAnnexC(respObj) }
                        this.onShareTemplate = {
                            val b64 = deviceRequestConfigToJsonString(config).encodeToByteArray().toBase64Url()
                            shortLinkTargetPath = "/verifier#template=$b64"
                            showShortLinkModal = true
                        }
                        this.onOpenInParser = { path -> openExternalTool(path) }
                    }
                }
            }

            VerifierStep.RESULTS -> {
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "minmax(0, 1.45fr) minmax(320px, 1fr)".unsafeCast<GridTemplateColumns>()
                        gap = 20.px
                        alignItems = AlignItems.start
                    }
                    ResultViewerPanel {
                        this.result = currentResult
                        this.docTypeRepo = docTypeRepo
                        this.runtime = runtime
                        this.trustEntriesVersion = trustEntriesVersion
                        this.hasTrustedIssuers = trustEntries.isNotEmpty()
                        this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                        this.onOpenInParser = { path -> openExternalTool(path) }
                        this.onOpenX509Inspector = { pem ->
                            openX509Inspector(pem)
                        }
                        this.onBackToConfigure = { step = VerifierStep.CONFIGURE_REQUEST }
                    }
                    TransactionLogPanel {
                        this.entries = logEntries
                        this.selectedLogId = selectedLogId
                        this.onSelectEntry = { entry -> openFromTransactionLog(entry) }
                        this.onReplayEntry = { entry ->
                            try {
                                config = deviceRequestConfigFromJsonString(entry.requestConfigJson)
                                invokeError = ""
                                step = VerifierStep.CONFIGURE_REQUEST
                            } catch (e: Throwable) {
                                invokeError = "Failed to hydrate config: ${e.message}"
                            }
                        }
                        this.onDeleteEntry = { id ->
                            val rt = runtime
                            if (rt != null) {
                                mainScope.launch {
                                    logEntries = rt.deleteTransactionLogEntry(id)
                                    if (selectedLogId == id) selectedLogId = null
                                }
                            }
                        }
                        this.onClearAll = {
                            val rt = runtime
                            if (rt != null) {
                                mainScope.launch {
                                    logEntries = rt.clearTransactionLog()
                                    selectedLogId = null
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Modals
    ReaderKeysModal {
        this.isOpen = showKeysModal
        this.onClose = { showKeysModal = false }
        this.runtime = runtime
        this.serverRoots = serverRoots
        this.poolStatuses = poolStatuses
        this.importedKeys = importedKeys
        this.ephemeralKeys = ephemeralKeys
        this.onRefreshPool = { profileId ->
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    val nextErrors = try {
                        rt.refreshPool(profileId)
                        poolErrors - profileId
                    } catch (e: Throwable) {
                        poolErrors + (profileId to (e.message ?: e.toString()))
                    }
                    poolErrors = nextErrors
                    poolStatuses = rt.getPoolStatuses(serverRoots, nextErrors)
                }
            }
        }
        this.onClearPool = { profileId ->
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    rt.clearPool(profileId)
                    val nextErrors = poolErrors - profileId
                    poolErrors = nextErrors
                    poolStatuses = rt.getPoolStatuses(serverRoots, nextErrors)
                }
            }
        }
        this.onAddImportedKey = { item ->
            importedKeys = importedKeys + item
        }
        this.onRemoveImportedKey = { id ->
            val ref = KeyRefs.imported(id)
            importedKeys = importedKeys.filterNot { it.id == id }
            config = removeDeletedKeyRefFromConfig(config, ref)
        }
        this.onAddEphemeralKey = { item ->
            ephemeralKeys = ephemeralKeys + item
        }
        this.onToggleEphemeralAutoRotate = { id, enabled ->
            ephemeralKeys = ephemeralKeys.map { if (it.id == id) it.copy(autoRotate = enabled) else it }
        }
        this.onRotateEphemeralKey = { id ->
            val target = ephemeralKeys.find { it.id == id }
            if (target != null) {
                mainScope.launch {
                    val rotated = generateSelfSignedReaderKey(
                        id = target.id,
                        label = target.label,
                        algorithm = target.algorithm,
                        subjectCn = target.certChain.certificates.firstOrNull()?.subject?.commonName
                            ?: "Multipaz Single-Use Reader",
                        autoRotate = target.autoRotate,
                    )
                    ephemeralKeys = ephemeralKeys.map { if (it.id == id) rotated else it }
                }
            }
        }
        this.onRemoveEphemeralKey = { id ->
            val ref = KeyRefs.auto(id)
            ephemeralKeys = ephemeralKeys.filterNot { it.id == id }
            config = removeDeletedKeyRefFromConfig(config, ref)
        }
        this.onOpenX509Inspector = { pem ->
            openX509Inspector(pem)
        }
    }

    TrustedIssuersModal {
        this.isOpen = showTrustedIssuersModal
        this.onClose = { showTrustedIssuersModal = false }
        this.runtime = runtime
        this.entries = trustEntries
        this.onEntriesChanged = {
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    trustEntries = rt.trustManager.getEntries()
                    trustEntriesVersion += 1
                }
            }
        }
        this.onOpenX509Inspector = { pem ->
            openX509Inspector(pem)
        }
    }

    AnnexAInvocationModal {
        this.isOpen = showAnnexAModal
        this.scheme = annexAScheme
        this.sessionEncryptionCurve = sessionEncryptionCurve
        this.config = config
        this.allZkSpecs = longfellowCircuits
        this.docTypeRepo = docTypeRepo
        this.resolveSigningKey = { keyRef ->
            val builtIns = mutableListOf<Pair<String, CertifiedKey>>()
            val ephems = mutableSetOf<String>()
            val resolved = resolveSigningKey(
                keyRef = keyRef,
                allowPlaceholder = false,
                pendingBuiltIns = builtIns,
                usedEphemerals = ephems,
            )
            if (builtIns.isNotEmpty()) annexAPendingBuiltIns = annexAPendingBuiltIns + builtIns
            if (ephems.isNotEmpty()) annexAPendingEphemerals = annexAPendingEphemerals + ephems
            resolved
        }
        this.onConsumeBuiltInKeys = {
            val rt = runtime
            if (rt != null) {
                annexAPendingBuiltIns
                    .distinctBy { (profileId, certKey) -> profileId to certKey.alias }
                    .forEach { (profileId, certKey) ->
                        rt.consumeCertifiedKey(profileId, certKey)
                    }
                poolStatuses = rt.getPoolStatuses(serverRoots, poolErrors)
            }
            rotateAutoEphemeralKeys(annexAPendingEphemerals)
        }
        this.onResult = { res ->
            showAnnexAModal = false
            mainScope.launch {
                recordResultAndNavigate(res)
            }
        }
        this.onCancelled = {
            showAnnexAModal = false
        }
        this.onClose = {
            showAnnexAModal = false
        }
        this.onOpenInParser = { path -> openExternalTool(path) }
    }

    val bleResolveSigningKey: suspend (String) -> Pair<AsymmetricKey.X509Compatible, Boolean> = { keyRef ->
        val builtIns = mutableListOf<Pair<String, CertifiedKey>>()
        val ephems = mutableSetOf<String>()
        val resolved = resolveSigningKey(
            keyRef = keyRef,
            allowPlaceholder = false,
            pendingBuiltIns = builtIns,
            usedEphemerals = ephems,
        )
        if (builtIns.isNotEmpty()) blePendingBuiltIns = blePendingBuiltIns + builtIns
        if (ephems.isNotEmpty()) blePendingEphemerals = blePendingEphemerals + ephems
        resolved
    }
    val bleConsumeBuiltInKeys: suspend () -> Unit = {
        val rt = runtime
        if (rt != null) {
            blePendingBuiltIns
                .distinctBy { (profileId, certKey) -> profileId to certKey.alias }
                .forEach { (profileId, certKey) ->
                    rt.consumeCertifiedKey(profileId, certKey)
                }
            poolStatuses = rt.getPoolStatuses(serverRoots, poolErrors)
        }
        rotateAutoEphemeralKeys(blePendingEphemerals)
    }

    ProximityBleReaderQrModal {
        this.isOpen = showProximityBleModal
        this.bleMaxWriteSize = bleMaxWriteSize
        this.sessionEncryptionCurve = sessionEncryptionCurve
        this.config = config
        this.allZkSpecs = longfellowCircuits
        this.docTypeRepo = docTypeRepo
        this.resolveSigningKey = bleResolveSigningKey
        this.onConsumeBuiltInKeys = bleConsumeBuiltInKeys
        this.onResult = { res ->
            showProximityBleModal = false
            mainScope.launch {
                recordResultAndNavigate(res)
            }
        }
        this.onCancelled = {
            showProximityBleModal = false
        }
        this.onClose = {
            showProximityBleModal = false
        }
        this.onOpenInParser = { path -> openExternalTool(path) }
    }

    ProximityBleDeviceQrModal {
        this.isOpen = showProximityBleDeviceQrModal
        this.bleMaxWriteSize = bleMaxWriteSize
        this.config = config
        this.allZkSpecs = longfellowCircuits
        this.docTypeRepo = docTypeRepo
        this.resolveSigningKey = bleResolveSigningKey
        this.onConsumeBuiltInKeys = bleConsumeBuiltInKeys
        this.onResult = { res ->
            showProximityBleDeviceQrModal = false
            mainScope.launch {
                recordResultAndNavigate(res)
            }
        }
        this.onCancelled = {
            showProximityBleDeviceQrModal = false
        }
        this.onClose = {
            showProximityBleDeviceQrModal = false
        }
        this.onOpenInParser = { path -> openExternalTool(path) }
    }

    ShortLinkModalComponent {
        this.isOpen = showShortLinkModal
        this.onClose = { showShortLinkModal = false }
        this.targetPath = shortLinkTargetPath
    }
}

private fun removeDeletedKeyRefFromConfig(config: DeviceRequestConfig, removedRef: String): DeviceRequestConfig {
    return config.copy(
        readerAuthAllKeyRefs = config.readerAuthAllKeyRefs.filterNot { it == removedRef },
        docRequests = config.docRequests.map { dr ->
            if (dr.readerAuthKeyRef == removedRef) dr.copy(readerAuthKeyRef = null) else dr
        },
    )
}
