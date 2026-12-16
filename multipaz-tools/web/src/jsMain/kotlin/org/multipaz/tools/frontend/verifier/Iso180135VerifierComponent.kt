@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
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
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.ShortLinkModalComponent
import org.multipaz.tools.frontend.getUrlHashPayload
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.useIsCompactViewport
import org.multipaz.trustmanagement.TrustEntry
import org.multipaz.util.UUID
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHexByteString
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
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import kotlin.js.JSON
import kotlin.js.Promise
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
    var builtInTrustEntries by useState<List<TrustEntry>>(emptyList())
    var builtInTrustEnabled by useState(true)
    val builtInTrustCoordinator = react.useMemo(emptyArray<Any?>()) { BuiltInTrustStateCoordinator() }
    var trustEntries by useState<List<TrustEntry>>(emptyList())
    var trustEntriesVersion by useState(0)
    var trustedAuthorityOptions by useState<List<TrustedAuthorityOption>>(emptyList())
    val activeTrustEntriesCount = (if (builtInTrustEnabled) builtInTrustEntries.size else 0) + trustEntries.size

    var importedKeys by useState<List<ImportedReaderKey>>(emptyList())
    var ephemeralKeys by useState<List<EphemeralReaderKey>>(emptyList())
    var previewPlaceholderKey by useState<AsymmetricKey.X509CertifiedExplicit?>(null)
    val importedKeysRef = useRef(importedKeys)
    importedKeysRef.current = importedKeys
    val ephemeralKeysRef = useRef(ephemeralKeys)
    ephemeralKeysRef.current = ephemeralKeys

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
    var nonceHex by useState { Crypto.secureRandom.nextBytes(32).toHex() }
    var hpkePrivateKey by useState<EcPrivateKey?>(null)
    var annexAScheme by useState("mdoc")
    var bleMaxWriteSize by useState(DEFAULT_WEB_BLE_MAX_WRITE_SIZE)
    var sessionEncryptionCurve by useState(EcCurve.P256)
    val previewSessionKeysRef = useRef(mutableMapOf<EcCurve, EcPrivateKey>())
    val hpkePrivateKeyRef = useRef<EcPrivateKey>(null)
    fun setHpkeKey(key: EcPrivateKey?) {
        hpkePrivateKeyRef.current = key
        hpkePrivateKey = key
    }
    val previewPlaceholderRef = useRef(previewPlaceholderKey)
    previewPlaceholderRef.current = previewPlaceholderKey
    val configRef = useRef(config)
    configRef.current = config

    fun updateConfig(updated: DeviceRequestConfig) {
        val prevKeys = configRef.current?.docRequests.orEmpty().mapNotNull { it.encryption?.recipientPrivateKey }
        val nextKeys = updated.docRequests.mapNotNull { it.encryption?.recipientPrivateKey }
        config = updated
        prevKeys.forEach { oldKey ->
            if (nextKeys.none { it === oldKey }) {
                try {
                    oldKey.close()
                } catch (_: Throwable) {
                }
            }
        }
    }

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
        trustEntries = rt.userTrustManager.getEntries()
        trustEntriesVersion += 1
    }

    // Initialize runtime, HPKE key, placeholder key, reader roots, and URL hash auto-load
    useEffectOnce {
        mainScope.launch {
            try {
                val freshHpke = try {
                    Crypto.createEcPrivateKey(EcCurve.P256)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
                setHpkeKey(freshHpke)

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
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
                previewPlaceholderKey = placeholder

                val rt = VerifierRuntime.initialize()

                val roots = try {
                    VerifierRuntime.fetchServerReaderRoots()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    emptyList()
                }
                rt.cacheServerRoots(roots)
                serverRoots = roots

                val builtIns = try {
                    VerifierRuntime.fetchServerTrustedIssuers()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    emptyList()
                }
                builtInTrustCoordinator.setDesiredEntries(builtIns)
                builtInTrustEntries = builtIns
                builtInTrustCoordinator.sync { target -> rt.setBuiltInTrustedIssuers(target) }

                refreshRuntimeState(rt, roots)
                runtime = rt

                // Parse deep-linked template or raw DeviceRequest from URL fragment
                val hashPayload = getUrlHashPayload()
                if (hashPayload.isNotEmpty() && hashPayload.length <= 512 * 1024) {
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
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (_: Throwable) {
                        // Ignore non-template URL hashes safely
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                invokeError = e.message ?: e.toString()
            }
        }
    }

    useEffectWithCleanup(Unit) {
        onCleanup {
            try {
                hpkePrivateKeyRef.current?.close()
            } catch (_: Throwable) {
            }
            try {
                previewPlaceholderRef.current?.privateKey?.close()
            } catch (_: Throwable) {
            }
            importedKeysRef.current.orEmpty().forEach {
                try {
                    it.privateKey.close()
                } catch (_: Throwable) {
                }
            }
            ephemeralKeysRef.current.orEmpty().forEach {
                try {
                    it.privateKey.close()
                } catch (_: Throwable) {
                }
            }
            configRef.current?.docRequests.orEmpty()
                .mapNotNull { it.encryption?.recipientPrivateKey }
                .forEach {
                    try {
                        it.close()
                    } catch (_: Throwable) {
                    }
                }
            previewSessionKeysRef.current?.values?.forEach {
                try {
                    it.close()
                } catch (_: Throwable) {
                }
            }
            previewSessionKeysRef.current?.clear()
        }
    }

    // Derive AKI quick-pick options from active Trusted Issuers (X.509 roots + VICAL certs)
    useEffectWithCleanup(builtInTrustEntries, trustEntries, builtInTrustEnabled) {
        var cancelled = false
        val activeEntries = buildList {
            addAll(trustEntries)
            if (builtInTrustEnabled) {
                addAll(builtInTrustEntries)
            }
        }
        val job: Job = mainScope.launch {
            val collected = collectTrustedAuthorityOptions(activeEntries)
            if (!cancelled) {
                trustedAuthorityOptions = collected
            }
        }
        onCleanup {
            cancelled = true
            job.cancel()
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
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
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
        val nonceBytes = rawNonceHex.trim().fromHexByteString()
        require(nonceBytes.size >= 16) { "Nonce must be at least 16 bytes (32 hex characters)" }
        val encryptionInfo = buildCborArray {
            add("dcapi")
            addCborMap {
                put("nonce", nonceBytes)
                put("recipientPublicKey", encKey.publicKey.toCoseKey().toDataItem())
            }
        }
        val b64EncInfo = Cbor.encode(encryptionInfo).toByteArray().toBase64Url()
        val dcapiInfoDigest = ByteString(
            Crypto.digest(
                Algorithm.SHA256,
                Cbor.encode(
                    buildCborArray {
                        add(b64EncInfo)
                        add(effectiveOrigin)
                    }
                ).toByteArray(),
            )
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

    suspend fun getPreviewSessionKey(curve: EcCurve, isCancelled: () -> Boolean = { false }): EcPrivateKey {
        val map = previewSessionKeysRef.current ?: return Crypto.createEcPrivateKey(curve)
        map[curve]?.let { return it }
        val generated = Crypto.createEcPrivateKey(curve)
        val existing = map[curve]
        if (isCancelled()) {
            try {
                generated.close()
            } catch (_: Throwable) {
            }
            throw CancellationException("Preview cancelled")
        }
        if (existing != null) {
            try {
                generated.close()
            } catch (_: Throwable) {
            }
            return existing
        }
        map[curve] = generated
        return generated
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
        if (config.docRequests.isEmpty() && config.rawDeviceRequestCdnOverride == null) {
            previewDeviceRequest = null
            previewW3cJson = ""
            previewDevReqHex = ""
            previewReaderEngagement = null
            previewReaderEngagementHex = ""
            previewSignatures = emptyList()
            previewPlaceholderUsed = false
            buildError = "At least one DocRequest must be configured"
            return@useEffectWithCleanup
        }

        var cancelled = false
        val job = mainScope.launch {
            var previewDocEncKeys: Map<Int, EcPrivateKey> = emptyMap()
            try {
                val (transcript, b64EncInfo, sampleRePair) = when (transport) {
                    VerifierTransport.ANNEX_C -> {
                        val key = hpkePrivateKeyRef.current ?: Crypto.createEcPrivateKey(EcCurve.P256).also {
                            if (!cancelled) {
                                setHpkeKey(it)
                            } else {
                                try {
                                    it.close()
                                } catch (_: Throwable) {
                                }
                            }
                        }
                        val ctx = computeAnnexCSessionContext(key, nonceHex, origin)
                        Triple(ctx.second, ctx.third, null to "")
                    }
                    VerifierTransport.ANNEX_A -> {
                        val key = getPreviewSessionKey(sessionEncryptionCurve) { cancelled }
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
                        val key = getPreviewSessionKey(sessionEncryptionCurve) { cancelled }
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
                previewDocEncKeys = built.docEncryptionPrivateKeys
                if (cancelled) return@launch

                val devReqItem = built.deviceRequest.toDataItem()
                val devReqBytes = Cbor.encode(devReqItem)
                val b64DevReq = devReqBytes.toByteArray().toBase64Url()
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
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                if (cancelled) return@launch
                buildError = e.message ?: e.toString()
                previewDeviceRequest = null
                previewW3cJson = ""
                previewDevReqHex = ""
                previewReaderEngagement = null
                previewReaderEngagementHex = ""
                previewSignatures = emptyList()
            } finally {
                previewDocEncKeys.values.forEach { key ->
                    try {
                        key.close()
                    } catch (_: Throwable) {
                    }
                }
            }
        }
        onCleanup {
            cancelled = true
            job.cancel()
        }
    }

    suspend fun rotateAutoEphemeralKeys(usedIds: Set<String>) {
        if (usedIds.isEmpty()) return
        val currentList = ephemeralKeysRef.current ?: ephemeralKeys
        val retiredKeys = mutableListOf<org.multipaz.crypto.PrivateKey>()
        val updated = currentList.map { ek ->
            if (ek.id in usedIds && ek.autoRotate) {
                try {
                    val leaf = ek.certChain.certificates.firstOrNull()
                    val rotated = generateSelfSignedReaderKey(
                        id = ek.id,
                        label = ek.label,
                        algorithm = ek.algorithm,
                        subjectCn = leaf?.subject?.commonName
                            ?: "Multipaz Single-Use Reader",
                        autoRotate = true,
                        dnsName = leaf?.subjectAlternativeNameDnsNames?.firstOrNull(),
                    )
                    retiredKeys += ek.privateKey
                    rotated
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    ek
                }
            } else {
                ek
            }
        }
        ephemeralKeys = updated
        retiredKeys.forEach { key ->
            try {
                key.close()
            } catch (_: Throwable) {
            }
        }
    }

    suspend fun rotateEphemeralDocEncryptionKeys() {
        val currentCfg = configRef.current ?: config
        if (currentCfg.docRequests.none { it.encryption.enabled && it.encryption.mode == "ephemeral" }) {
            return
        }
        val updatedDocRequests = currentCfg.docRequests.map { dr ->
            if (dr.encryption.enabled && dr.encryption.mode == "ephemeral") {
                try {
                    val targetCurve = encryptionCurveFromName(dr.encryption.ephemeralCurve)
                    val freshKey = Crypto.createEcPrivateKey(targetCurve)
                    val freshNonce = Crypto.secureRandom.nextBytes(16).toHex()
                    dr.copy(
                        encryption = dr.encryption.copy(
                            recipientPrivateKey = freshKey,
                            nonceHex = freshNonce,
                        )
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    dr
                }
            } else {
                dr
            }
        }
        updateConfig(currentCfg.copy(docRequests = updatedDocRequests))
    }

    fun recordResultAndNavigate(res: VerifierResponseResult) {
        currentResult = res
        step = VerifierStep.RESULTS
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
        val nonceBytes = rawNonceHex.trim().fromHexByteString()
        val dcResponse = VerificationUtil.decryptDcResponse(
            response = responseObj,
            nonce = nonceBytes,
            origin = effectiveOrigin,
            responseEncryptionKey = AsymmetricKey.anonymous(hpkeKey),
        )
        if (dcResponse !is MdocApiDcResponse) {
            throw IllegalStateException("Expected MdocApiDcResponse for org-iso-mdoc protocol")
        }
        val rawRespBytes = Cbor.encode(dcResponse.deviceResponse)
        val rawTranscriptBytes = Cbor.encode(dcResponse.sessionTranscript)
        val devRespObj = DeviceResponse.fromDataItem(dcResponse.deviceResponse)

        val evaluated = evaluateDeviceResponseVerification(
            devResp = devRespObj,
            sessionTranscript = dcResponse.sessionTranscript,
            eReaderKey = null,
            deviceRequest = builtDevReq,
            documentTypeRepository = docTypeRepo,
            docEncryptionPrivateKeys = docEncryptionKeys,
            trustManager = runtime?.trustManager,
            trustEntriesCount = activeTrustEntriesCount,
        )

        val res = VerifierResponseResult(
            transport = VerifierTransport.ANNEX_C,
            timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
            title = config.title,
            deviceResponse = devRespObj,
            deviceRequest = builtDevReq,
            sessionTranscript = dcResponse.sessionTranscript,
            docEncryptionKeys = emptyMap(),
            verificationError = evaluated.verificationError,
            verificationStatus = evaluated.verificationStatus,
            zkpUnverified = evaluated.zkpUnverified,
            decryptedEncryptedBlocks = evaluated.decryptedBlocks,
            coreVerifyError = evaluated.coreVerifyError,
            hasZkVerifyFailure = evaluated.hasZkVerifyFailure,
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
            var encKey: EcPrivateKey? = null
            var createdNewHpke = false
            var rotatedHpke = false
            var builtDocEncKeys: Map<Int, EcPrivateKey> = emptyMap()
            try {
                val navCreds = window.navigator.asDynamic().credentials
                if (navCreds == null || navCreds.get == null) {
                    error("Digital Credentials API (navigator.credentials.get) is not supported in this browser.")
                }

                val currentHpke = hpkePrivateKeyRef.current ?: Crypto.createEcPrivateKey(EcCurve.P256).also {
                    setHpkeKey(it)
                    createdNewHpke = true
                }
                encKey = currentHpke
                val usedNonceHex = nonceHex
                val usedOrigin = origin
                val (encryptionInfo, transcript, b64EncInfo) = computeAnnexCSessionContext(currentHpke, usedNonceHex, usedOrigin)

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
                builtDocEncKeys = built.docEncryptionPrivateKeys
                val devReqBytes = Cbor.encode(built.deviceRequest.toDataItem())
                val encInfoHex = Cbor.encode(encryptionInfo).toHex()
                val w3cObj = buildJsonObject {
                    putJsonObject("digital") {
                        putJsonArray("requests") {
                            addJsonObject {
                                put("protocol", "org-iso-mdoc")
                                putJsonObject("data") {
                                    put("deviceRequest", devReqBytes.toByteArray().toBase64Url())
                                    put("encryptionInfo", b64EncInfo)
                                }
                            }
                        }
                    }
                }
                val w3cJson = Json { prettyPrint = true }.encodeToString(JsonObject.serializer(), w3cObj)
                val reqJsObject = JSON.parse<dynamic>(w3cJson)

                val credResponsePromise = navCreds.get(reqJsObject).unsafeCast<Promise<dynamic>>()

                // Commit certified key consumption & single-use key/nonce rotation on live request invocation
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
                rotateEphemeralDocEncryptionKeys()
                nonceHex = Crypto.secureRandom.nextBytes(32).toHex()
                try {
                    setHpkeKey(Crypto.createEcPrivateKey(EcCurve.P256))
                    rotatedHpke = true
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    if (hpkePrivateKeyRef.current === currentHpke) {
                        setHpkeKey(null)
                    }
                    rotatedHpke = true
                }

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
                    hpkeKey = currentHpke,
                    rawNonceHex = usedNonceHex,
                    effectiveOrigin = usedOrigin,
                    builtDevReq = built.deviceRequest,
                    docEncryptionKeys = builtDocEncKeys,
                    rawReqHex = devReqBytes.toHex(),
                    rawEncInfoHex = encInfoHex,
                    w3cJson = w3cJson,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                val msg = e.message ?: e.toString()
                invokeError = msg
            } finally {
                builtDocEncKeys.values.forEach { key ->
                    try {
                        key.close()
                    } catch (_: Throwable) {
                    }
                }
                if ((rotatedHpke || createdNewHpke) && encKey != null && encKey !== hpkePrivateKeyRef.current) {
                    try {
                        encKey.close()
                    } catch (_: Throwable) {
                    }
                }
                isInvoking = false
            }
        }
    }

    fun handleManualDecryptAnnexC(responseObj: JsonObject) {
        mainScope.launch {
            invokeError = ""
            var builtDocEncKeys: Map<Int, EcPrivateKey> = emptyMap()
            try {
                val encKey = hpkePrivateKeyRef.current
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
                builtDocEncKeys = built.docEncryptionPrivateKeys
                handleAnnexCResponseJson(
                    responseObj = responseObj,
                    hpkeKey = encKey,
                    rawNonceHex = nonceHex,
                    effectiveOrigin = origin,
                    builtDevReq = built.deviceRequest,
                    docEncryptionKeys = builtDocEncKeys,
                    rawReqHex = Cbor.encode(built.deviceRequest.toDataItem()).toHex(),
                    rawEncInfoHex = Cbor.encode(encryptionInfo).toHex(),
                    w3cJson = previewW3cJson,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                invokeError = "Manual decrypt failed: ${e.message ?: e.toString()}"
            } finally {
                builtDocEncKeys.values.forEach { key ->
                    try {
                        key.close()
                    } catch (_: Throwable) {
                    }
                }
            }
        }
    }

    fun openExternalTool(pathWithHash: String) {
        if (!openExternalVerifierTool(pathWithHash)) {
            invokeError = "Blocked unsafe external tool path."
        }
    }

    fun openX509Inspector(pem: String) {
        openExternalTool(buildX509InspectorPath(pem))
    }

    // Track Pending Annex A & BLE built-ins & ephemerals in refs so callbacks read latest state
    val annexAPendingBuiltInsRef = useRef<List<Pair<String, CertifiedKey>>>(emptyList())
    val annexAPendingEphemeralsRef = useRef<Set<String>>(emptySet())
    val blePendingBuiltInsRef = useRef<List<Pair<String, CertifiedKey>>>(emptyList())
    val blePendingEphemeralsRef = useRef<Set<String>>(emptySet())
    val bleDeviceQrPendingBuiltInsRef = useRef<List<Pair<String, CertifiedKey>>>(emptyList())
    val bleDeviceQrPendingEphemeralsRef = useRef<Set<String>>(emptySet())

    fun makeBleKeyCallbacks(
        builtInsRef: react.RefObject<List<Pair<String, CertifiedKey>>>,
        ephemsRef: react.RefObject<Set<String>>,
    ): Pair<suspend (String) -> Pair<AsymmetricKey.X509Compatible, Boolean>, suspend () -> Unit> {
        val resolver: suspend (String) -> Pair<AsymmetricKey.X509Compatible, Boolean> = { keyRef ->
            val builtIns = mutableListOf<Pair<String, CertifiedKey>>()
            val ephems = mutableSetOf<String>()
            val resolved = resolveSigningKey(
                keyRef = keyRef,
                allowPlaceholder = false,
                pendingBuiltIns = builtIns,
                usedEphemerals = ephems,
            )
            if (builtIns.isNotEmpty()) {
                builtInsRef.current = (builtInsRef.current ?: emptyList()) + builtIns
            }
            if (ephems.isNotEmpty()) {
                ephemsRef.current = (ephemsRef.current ?: emptySet()) + ephems
            }
            resolved
        }
        val consumer: suspend () -> Unit = {
            val rt = runtime
            if (rt != null) {
                (builtInsRef.current ?: emptyList())
                    .distinctBy { (profileId, certKey) -> profileId to certKey.alias }
                    .forEach { (profileId, certKey) ->
                        rt.consumeCertifiedKey(profileId, certKey)
                    }
                builtInsRef.current = emptyList()
                poolStatuses = rt.getPoolStatuses(serverRoots, poolErrors)
            }
            val usedEphems = ephemsRef.current ?: emptySet()
            ephemsRef.current = emptySet()
            rotateAutoEphemeralKeys(usedEphems)
            rotateEphemeralDocEncryptionKeys()
        }
        return resolver to consumer
    }

    val totalKeyCount = poolStatuses.count { it.browserSupported } + importedKeys.size + ephemeralKeys.size
    val isPhone = useIsCompactViewport(COMPACT_PHONE_BREAKPOINT_PX)
    var mobileStep2Pane by useState("run") // "run" | "configure"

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
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 14.px
                    borderRadius = 12.px
                }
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
                        css {
                            fontSize = 24.px
                            fontWeight = FontWeight.bold
                            color = Color(VerifierColors.SLATE_100)
                            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                                fontSize = 20.px
                            }
                        }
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
                        +"🛡 Trusted Issuers ($activeTrustEntriesCount)"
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
                    Triple(VerifierStep.RESULTS, "3. Results", currentResult != null),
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
                        updateConfig(selectedConfig)
                        invokeError = ""
                        mobileStep2Pane = if (selectedConfig.docRequests.isEmpty()) "configure" else "run"
                        step = VerifierStep.CONFIGURE_REQUEST
                    }
                }
            }

            VerifierStep.CONFIGURE_REQUEST -> {
                if (isPhone) {
                    div {
                        css {
                            display = Display.flex
                            gap = 6.px
                            width = 100.pct
                            background = Color(VerifierColors.SLATE_900)
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                            borderRadius = 10.px
                            padding = 4.px
                        }
                        listOf(
                            "run" to "🚀 Run & Preview",
                            "configure" to "⚙️ Configure Request",
                        ).forEach { (paneId, paneLabel) ->
                            val active = mobileStep2Pane == paneId
                            button {
                                key = "iso-mobile-pane-$paneId"
                                css {
                                    flexGrow = number(1.0)
                                    padding = Padding(9.px, 10.px)
                                    borderRadius = 7.px
                                    border = None.none
                                    background = Color(if (active) VerifierColors.BLUE_600 else "transparent")
                                    color = Color(if (active) "#ffffff" else VerifierColors.SLATE_300)
                                    fontSize = 13.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                onClick = { mobileStep2Pane = paneId }
                                +paneLabel
                            }
                        }
                    }
                }
                div {
                    css {
                        display = Display.grid
                        gridTemplateColumns = "minmax(0, 1.35fr) minmax(360px, 1fr)".unsafeCast<GridTemplateColumns>()
                        gap = 20.px
                        alignItems = AlignItems.start
                        onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                            gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                            gap = 14.px
                        }
                    }
                    val defaultKey = poolStatuses.firstOrNull { it.browserSupported }?.profileId
                        ?.let { "builtin:$it" } ?: KeyRefs.BUILTIN_P384
                    div {
                        css {
                            minWidth = 0.px
                            if (isPhone && mobileStep2Pane != "configure") {
                                display = None.none
                            }
                        }
                        RequestWorkbenchStep {
                            this.config = config
                            this.docTypeRepo = docTypeRepo
                            this.longfellowCircuits = longfellowCircuits
                            this.poolStatuses = poolStatuses
                            this.importedKeys = importedKeys
                            this.ephemeralKeys = ephemeralKeys
                            this.trustedAuthorityOptions = trustedAuthorityOptions
                            this.previewDeviceRequest = previewDeviceRequest
                            this.onChangeConfig = { updated -> updateConfig(updated) }
                            this.onBackToSelect = { step = VerifierStep.SELECT_REQUEST }
                            this.onOpenKeysModal = { showKeysModal = true }
                            this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                            this.onImportDeviceRequest = { rawText ->
                                val parsedDevReq = parseEncodedDeviceRequestInput(rawText)
                                val importedCfg = configFromDeviceRequest(
                                    devReq = parsedDevReq,
                                    titleOverride = null,
                                    docTypeRepo = docTypeRepo,
                                    defaultKeyRef = defaultKey,
                                )
                                updateConfig(importedCfg)
                                invokeError = ""
                            }
                        }
                    }
                    div {
                        css {
                            minWidth = 0.px
                            onMaxWidth(STACKED_LAYOUT_BREAKPOINT_PX) {
                                order = integer(-1)
                            }
                            if (isPhone && mobileStep2Pane != "run") {
                                display = None.none
                            }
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
                        this.onRegenerateNonce = { nonceHex = Crypto.secureRandom.nextBytes(32).toHex() }
                        this.onRegenerateHpkeKey = {
                            mainScope.launch {
                                try {
                                    val oldKey = hpkePrivateKeyRef.current
                                    setHpkeKey(Crypto.createEcPrivateKey(EcCurve.P256))
                                    try {
                                        oldKey?.close()
                                    } catch (_: Throwable) {
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Error) {
                                    throw e
                                } catch (e: Throwable) {
                                    invokeError = e.message ?: e.toString()
                                }
                            }
                        }
                        this.onChangeAnnexAScheme = { annexAScheme = it }
                        this.onChangeBleMaxWriteSize = { bleMaxWriteSize = it }
                        this.onChangeSessionEncryptionCurve = { sessionEncryptionCurve = it }
                        this.onInvokeAnnexC = { handleInvokeAnnexC() }
                        this.onInvokeAnnexA = {
                            invokeError = ""
                            annexAPendingBuiltInsRef.current = emptyList()
                            annexAPendingEphemeralsRef.current = emptySet()
                            showAnnexAModal = true
                        }
                        this.onInvokeProximityBle = {
                            invokeError = ""
                            blePendingBuiltInsRef.current = emptyList()
                            blePendingEphemeralsRef.current = emptySet()
                            showProximityBleModal = true
                        }
                        this.onInvokeProximityBleDeviceQr = {
                            invokeError = ""
                            bleDeviceQrPendingBuiltInsRef.current = emptyList()
                            bleDeviceQrPendingEphemeralsRef.current = emptySet()
                            showProximityBleDeviceQrModal = true
                        }
                        this.onManualDecryptAnnexC = { respObj -> handleManualDecryptAnnexC(respObj) }
                        this.onShareTemplate = {
                            val b64 = deviceRequestConfigToJsonString(config).encodeToByteArray().toBase64Url()
                            shortLinkTargetPath = "/verifier#template=$b64"
                            showShortLinkModal = true
                        }
                            this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                            this.onOpenInParser = { path -> openExternalTool(path) }
                        }
                    }
                }
            }

            VerifierStep.RESULTS -> {
                ResultViewerPanel {
                    this.result = currentResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = runtime
                    this.trustEntriesVersion = trustEntriesVersion
                    this.hasTrustedIssuers = activeTrustEntriesCount > 0
                    this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                    this.onOpenInParser = { path -> openExternalTool(path) }
                    this.onOpenX509Inspector = { pem ->
                        openX509Inspector(pem)
                    }
                    this.onBackToConfigure = { step = VerifierStep.CONFIGURE_REQUEST }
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
                    try {
                        val nextErrors = try {
                            rt.refreshPool(profileId)
                            poolErrors - profileId
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Error) {
                            throw e
                        } catch (e: Throwable) {
                            poolErrors + (profileId to (e.message ?: e.toString()))
                        }
                        poolErrors = nextErrors
                        poolStatuses = rt.getPoolStatuses(serverRoots, nextErrors)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        invokeError = e.message ?: e.toString()
                    }
                }
            }
        }
        this.onClearPool = { profileId ->
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    try {
                        rt.clearPool(profileId)
                        val nextErrors = poolErrors - profileId
                        poolErrors = nextErrors
                        poolStatuses = rt.getPoolStatuses(serverRoots, nextErrors)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        invokeError = e.message ?: e.toString()
                    }
                }
            }
        }
        this.onAddImportedKey = { item ->
            importedKeys = importedKeys + item
        }
        this.onRemoveImportedKey = { id ->
            val ref = KeyRefs.imported(id)
            val removed = importedKeys.filter { it.id == id }
            importedKeys = importedKeys.filterNot { it.id == id }
            updateConfig(removeDeletedKeyRefFromConfig(config, ref))
            removed.forEach {
                try {
                    it.privateKey.close()
                } catch (_: Throwable) {
                }
            }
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
                    try {
                        val leaf = target.certChain.certificates.firstOrNull()
                        val rotated = generateSelfSignedReaderKey(
                            id = target.id,
                            label = target.label,
                            algorithm = target.algorithm,
                            subjectCn = leaf?.subject?.commonName
                                ?: "Multipaz Single-Use Reader",
                            autoRotate = target.autoRotate,
                            dnsName = leaf?.subjectAlternativeNameDnsNames?.firstOrNull(),
                        )
                        ephemeralKeys = ephemeralKeys.map { if (it.id == id) rotated else it }
                        try {
                            target.privateKey.close()
                        } catch (_: Throwable) {
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        invokeError = e.message ?: e.toString()
                    }
                }
            }
        }
        this.onRemoveEphemeralKey = { id ->
            val ref = KeyRefs.auto(id)
            val removed = ephemeralKeys.filter { it.id == id }
            ephemeralKeys = ephemeralKeys.filterNot { it.id == id }
            updateConfig(removeDeletedKeyRefFromConfig(config, ref))
            removed.forEach {
                try {
                    it.privateKey.close()
                } catch (_: Throwable) {
                }
            }
        }
        this.onOpenX509Inspector = { pem ->
            openX509Inspector(pem)
        }
    }

    TrustedIssuersModal {
        this.isOpen = showTrustedIssuersModal
        this.onClose = { showTrustedIssuersModal = false }
        this.runtime = runtime
        this.builtInEntries = builtInTrustEntries
        this.builtInEnabled = builtInTrustEnabled
        this.onToggleBuiltInEnabled = { enabled ->
            builtInTrustEnabled = enabled
            builtInTrustCoordinator.setDesiredEnabled(enabled)
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    try {
                        builtInTrustCoordinator.sync { target -> rt.setBuiltInTrustedIssuers(target) }
                        trustEntriesVersion += 1
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        invokeError = e.message ?: e.toString()
                    }
                }
            }
        }
        this.entries = trustEntries
        this.onEntriesChanged = {
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    try {
                        trustEntries = rt.userTrustManager.getEntries()
                        trustEntriesVersion += 1
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Throwable) {
                        invokeError = e.message ?: e.toString()
                    }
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
        this.runtime = runtime
        this.trustEntriesCount = activeTrustEntriesCount
        this.resolveSigningKey = { keyRef ->
            val builtIns = mutableListOf<Pair<String, CertifiedKey>>()
            val ephems = mutableSetOf<String>()
            val resolved = resolveSigningKey(
                keyRef = keyRef,
                allowPlaceholder = false,
                pendingBuiltIns = builtIns,
                usedEphemerals = ephems,
            )
            if (builtIns.isNotEmpty()) {
                annexAPendingBuiltInsRef.current = (annexAPendingBuiltInsRef.current ?: emptyList()) + builtIns
            }
            if (ephems.isNotEmpty()) {
                annexAPendingEphemeralsRef.current = (annexAPendingEphemeralsRef.current ?: emptySet()) + ephems
            }
            resolved
        }
        this.onConsumeBuiltInKeys = {
            val rt = runtime
            if (rt != null) {
                (annexAPendingBuiltInsRef.current ?: emptyList())
                    .distinctBy { (profileId, certKey) -> profileId to certKey.alias }
                    .forEach { (profileId, certKey) ->
                        rt.consumeCertifiedKey(profileId, certKey)
                    }
                annexAPendingBuiltInsRef.current = emptyList()
                poolStatuses = rt.getPoolStatuses(serverRoots, poolErrors)
            }
            val usedEphems = annexAPendingEphemeralsRef.current ?: emptySet()
            annexAPendingEphemeralsRef.current = emptySet()
            rotateAutoEphemeralKeys(usedEphems)
            rotateEphemeralDocEncryptionKeys()
        }
        this.onResult = { res ->
            showAnnexAModal = false
            recordResultAndNavigate(res)
        }
        this.onCancelled = {
            showAnnexAModal = false
        }
        this.onClose = {
            showAnnexAModal = false
        }
        this.onOpenInParser = { path -> openExternalTool(path) }
    }

    val (bleResolveSigningKey, bleConsumeBuiltInKeys) = makeBleKeyCallbacks(
        builtInsRef = blePendingBuiltInsRef,
        ephemsRef = blePendingEphemeralsRef,
    )
    val (bleDeviceQrResolveSigningKey, bleDeviceQrConsumeBuiltInKeys) = makeBleKeyCallbacks(
        builtInsRef = bleDeviceQrPendingBuiltInsRef,
        ephemsRef = bleDeviceQrPendingEphemeralsRef,
    )

    ProximityBleReaderQrModal {
        this.isOpen = showProximityBleModal
        this.bleMaxWriteSize = bleMaxWriteSize
        this.sessionEncryptionCurve = sessionEncryptionCurve
        this.config = config
        this.allZkSpecs = longfellowCircuits
        this.docTypeRepo = docTypeRepo
        this.runtime = runtime
        this.trustEntriesCount = activeTrustEntriesCount
        this.resolveSigningKey = bleResolveSigningKey
        this.onConsumeBuiltInKeys = bleConsumeBuiltInKeys
        this.onResult = { res ->
            showProximityBleModal = false
            recordResultAndNavigate(res)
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
        this.runtime = runtime
        this.trustEntriesCount = activeTrustEntriesCount
        this.resolveSigningKey = bleDeviceQrResolveSigningKey
        this.onConsumeBuiltInKeys = bleDeviceQrConsumeBuiltInKeys
        this.onResult = { res ->
            showProximityBleDeviceQrModal = false
            recordResultAndNavigate(res)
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
