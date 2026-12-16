@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X509Cert
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.certifiedkeys.CertifiedKey
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.STACKED_LAYOUT_BREAKPOINT_PX
import org.multipaz.tools.frontend.ShortLinkModalComponent
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.useIsCompactViewport
import org.multipaz.tools.frontend.verifier.BuiltInPoolStatus
import org.multipaz.tools.frontend.verifier.BuiltInTrustStateCoordinator
import org.multipaz.tools.frontend.verifier.EphemeralReaderKey
import org.multipaz.tools.frontend.verifier.ImportedReaderKey
import org.multipaz.tools.frontend.verifier.KeyRefs
import org.multipaz.tools.frontend.verifier.ReaderKeysModal
import org.multipaz.tools.frontend.verifier.ReaderRootSummaryDto
import org.multipaz.tools.frontend.verifier.TrustedAuthorityOption
import org.multipaz.tools.frontend.verifier.TrustedIssuersModal
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.tools.frontend.verifier.VerifierRuntime
import org.multipaz.tools.frontend.verifier.buildX509InspectorPath
import org.multipaz.tools.frontend.verifier.collectTrustedAuthorityOptions
import org.multipaz.tools.frontend.verifier.createVerifierDocTypeRepository
import org.multipaz.tools.frontend.verifier.generateSelfSignedReaderKey
import org.multipaz.tools.frontend.verifier.newUiId
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import org.multipaz.tools.frontend.verifier.validateJsonNestingDepth
import org.multipaz.trustmanagement.CompositeTrustManager
import org.multipaz.trustmanagement.TrustEntry
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.verification.VerifierIdentity
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.useEffectWithCleanup
import react.useMemo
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
import kotlin.js.Promise

private enum class OpenId4VpWizardStep {
    CATALOG,
    WORKBENCH,
    RESULTS,
}

val OpenId4VpVerifierComponent: FC<Props> = FC {
    val docTypeRepository = useMemo { createVerifierDocTypeRepository() }
    val builtInTrustCoordinator = useMemo { BuiltInTrustStateCoordinator() }

    var runtime by useState<VerifierRuntime?>(null)
    var initError by useState("")
    var serverRoots by useState<List<ReaderRootSummaryDto>>(emptyList())
    var poolStatuses by useState<List<BuiltInPoolStatus>>(emptyList())
    var importedKeys by useState<List<ImportedReaderKey>>(emptyList())
    var ephemeralKeys by useState<List<EphemeralReaderKey>>(emptyList())
    val ephemeralKeysRef = useRef<List<EphemeralReaderKey>>(emptyList())
    ephemeralKeysRef.current = ephemeralKeys

    var previewPlaceholderKey by useState<AsymmetricKey.X509Certified?>(null)
    val previewPlaceholderRef = useRef<AsymmetricKey.X509Certified>(null)
    previewPlaceholderRef.current = previewPlaceholderKey

    // Trusted Issuers state
    var builtInTrustEntries by useState<List<TrustEntry>>(emptyList())
    var builtInTrustEnabled by useState(true)
    var trustEntries by useState<List<TrustEntry>>(emptyList())
    var trustEntriesVersion by useState(0)
    var trustedAuthorityOptions by useState<List<TrustedAuthorityOption>>(emptyList())

    // Wizard state
    var step by useState(OpenId4VpWizardStep.CATALOG)
    var mobileStep2Pane by useState("run") // "run" | "configure"
    var draft by useState { OpenId4VpRequestDraft() }
    var previewRequest by useState<AuthorizationRequest?>(null)
    var previewTranscriptHex by useState("")
    var previewError by useState("")
    var signerResolutions by useState<Map<String, OpenId4VpClientIdResolution>>(emptyMap())
    var previewEncryptionKeys by useState<List<OpenId4VpSessionEncryptionKey>>(emptyList())
    val previewEncKeysRef = useRef<Map<String, OpenId4VpSessionEncryptionKey>>(null)

    var isInvoking by useState(false)
    var invokeError by useState("")
    var verificationResult by useState<OpenId4VpVerificationResult?>(null)

    // Modals
    var showKeysModal by useState(false)
    var showTrustedIssuersModal by useState(false)
    var showUriSchemeModal by useState(false)
    var showShortLinkModal by useState(false)
    var shortLinkTargetPath by useState("/verifier-openid4vp")

    val dcApiAvailable = useMemo {
        runCatching {
            val creds = window.navigator.asDynamic().credentials
            creds != null && js("typeof creds.get === 'function'") as Boolean
        }.getOrDefault(false)
    }

    suspend fun refreshRuntimeState(
        rt: VerifierRuntime,
        roots: List<ReaderRootSummaryDto> = serverRoots,
    ) {
        poolStatuses = rt.getPoolStatuses(roots, emptyMap())
        trustEntries = rt.userTrustManager.getEntries()
    }

    fun defaultSignerKeyRef(): String {
        val builtInFirst = poolStatuses.firstOrNull { it.cachedKeyCount > 0 }?.profileId
        return when {
            builtInFirst != null -> "builtin:$builtInFirst"
            ephemeralKeys.isNotEmpty() -> KeyRefs.auto(ephemeralKeys.first().id)
            importedKeys.isNotEmpty() -> KeyRefs.imported(importedKeys.first().id)
            else -> KeyRefs.BUILTIN_P384
        }
    }

    fun defaultClientIdPrefix(keyRef: String): OpenId4VpClientIdPrefix {
        val host = window.location.hostname
        val hasMatchingSan = when {
            keyRef.startsWith("builtin:") -> {
                val pid = keyRef.removePrefix("builtin:")
                val pem = serverRoots.find { it.id == pid }?.certPem
                val sanNames = pem?.let { runCatching { X509Cert.fromPem(it).subjectAlternativeNameDnsNames }.getOrNull() }
                    ?: emptyList()
                sanNames.any { it.equals(host, ignoreCase = true) }
            }
            keyRef.startsWith("auto:") -> {
                val ek = ephemeralKeys.find { it.id == keyRef.removePrefix("auto:") }
                ek?.certChain?.certificates?.firstOrNull()?.subjectAlternativeNameDnsNames?.any {
                    it.equals(host, ignoreCase = true)
                } == true
            }
            else -> true
        }
        return if (hasMatchingSan) OpenId4VpClientIdPrefix.X509_SAN_DNS else OpenId4VpClientIdPrefix.X509_HASH
    }

    fun openExternalTool(pathWithHash: String) {
        if (!openExternalVerifierTool(pathWithHash)) {
            invokeError = "Blocked unsafe external tool path."
        }
    }

    fun openX509Inspector(pem: String) {
        openExternalTool(buildX509InspectorPath(pem))
    }

    suspend fun rotateAutoEphemeralKeys(usedIds: Set<String>) {
        if (usedIds.isEmpty()) return
        val currentList = ephemeralKeysRef.current ?: ephemeralKeys
        val retired = mutableListOf<PrivateKey>()
        val updated = currentList.map { ek ->
            if (ek.id in usedIds && ek.autoRotate) {
                try {
                    val leaf = ek.certChain.certificates.firstOrNull()
                    val rotated = generateSelfSignedReaderKey(
                        id = ek.id,
                        label = ek.label,
                        algorithm = ek.algorithm,
                        subjectCn = leaf?.subject?.commonName ?: "Multipaz Single-Use Reader",
                        autoRotate = true,
                        dnsName = leaf?.subjectAlternativeNameDnsNames?.firstOrNull(),
                    )
                    retired += ek.privateKey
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
        retired.forEach { key -> runCatching { key.close() } }
    }

    // Initialization & cleanup
    useEffectWithCleanup(Unit) {
        var cancelled = false
        val job: Job = mainScope.launch {
            try {
                val rt = VerifierRuntime.initialize()
                if (cancelled) return@launch
                runtime = rt

                val roots = try {
                    VerifierRuntime.fetchServerReaderRoots()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    emptyList()
                }
                if (cancelled) return@launch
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

                val placeholder = try {
                    val gen = generateSelfSignedReaderKey(
                        id = "preview-placeholder",
                        label = "Preview Placeholder (Self-Signed)",
                        algorithm = Algorithm.ESP256,
                        subjectCn = window.location.hostname.ifBlank { "Multipaz Single-Use Reader" },
                        autoRotate = false,
                        dnsName = window.location.hostname.takeIf { it.isNotBlank() },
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
                if (cancelled) {
                    runCatching { placeholder?.privateKey?.close() }
                    return@launch
                }
                previewPlaceholderKey = placeholder

                val initialSelfSigned = try {
                    generateSelfSignedReaderKey(
                        id = newUiId("auto"),
                        label = "Single-Use ${Algorithm.ESP256.name} (${window.location.hostname.ifBlank { "local" }})",
                        algorithm = Algorithm.ESP256,
                        subjectCn = "Multipaz OpenID4VP Verifier",
                        autoRotate = true,
                        dnsName = window.location.hostname.takeIf { it.isNotBlank() },
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
                if (!cancelled && initialSelfSigned != null) {
                    ephemeralKeys = listOf(initialSelfSigned)
                } else {
                    runCatching { initialSelfSigned?.privateKey?.close() }
                }

                // Hydrate URL #template=... if present
                val hash = window.location.hash
                if (hash.startsWith("#template=")) {
                    val encoded = hash.removePrefix("#template=")
                    val firstId = rt.getPoolStatuses(roots, emptyMap()).firstOrNull()?.profileId ?: "p384"
                    val kRef = "builtin:$firstId"
                    val decoded = decodeOpenId4VpTemplateFromBase64Url(encoded, defaultKeyRef = kRef)
                    draft = decoded
                    step = OpenId4VpWizardStep.WORKBENCH
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Exception) {
                initError = e.message ?: e.toString()
            }
        }
        onCleanup {
            cancelled = true
            job.cancel()
            previewEncKeysRef.current?.values?.forEach { key -> runCatching { key.privateKey.close() } }
            previewEncKeysRef.current = null
            runCatching { (previewPlaceholderRef.current as? AsymmetricKey.X509CertifiedExplicit)?.privateKey?.close() }
            ephemeralKeysRef.current?.forEach { ek -> runCatching { ek.privateKey.close() } }
        }
    }

    // Live request & JWE key preview builder (never consumes built-in pool keys)
    useEffectWithCleanup(step, draft, runtime, poolStatuses, importedKeys, ephemeralKeys, previewPlaceholderKey) {
        if (step != OpenId4VpWizardStep.WORKBENCH) {
            onCleanup {}
            return@useEffectWithCleanup
        }
        var cancelled = false
        val rt = runtime
        val job: Job = mainScope.launch {
            val newlyCreatedEncKeys = mutableListOf<OpenId4VpSessionEncryptionKey>()
            try {
                val dcql = draftToDcqlQuery(draft)
                val activeEncKeys: List<OpenId4VpSessionEncryptionKey> = if (draft.encryptResponse) {
                    require(draft.responseEncryptionKeys.isNotEmpty()) {
                        "At least one response encryption key is required when JWE encryption is enabled"
                    }
                    require(draft.responseEncryptionKeys.size <= MAX_OPENID4VP_ENCRYPTION_KEYS) {
                        "At most $MAX_OPENID4VP_ENCRYPTION_KEYS response encryption keys are supported"
                    }
                    val existingMap = previewEncKeysRef.current ?: emptyMap()
                    val nextMap = linkedMapOf<String, OpenId4VpSessionEncryptionKey>()
                    for (spec in draft.responseEncryptionKeys) {
                        val cleanKid = spec.kid.trim().takeIf { it.isNotEmpty() }
                        val reused = existingMap[spec.id]
                        val entry = if (
                            reused != null &&
                            reused.alg == spec.alg &&
                            matchesOpenId4VpEncryptionKeySpec(reused.privateKey, spec)
                        ) {
                            reused.copy(kid = cleanKid)
                        } else {
                            OpenId4VpSessionEncryptionKey(
                                specId = spec.id,
                                kid = cleanKid,
                                privateKey = createOpenId4VpEncryptionPrivateKey(spec.alg, spec.curve),
                                alg = spec.alg,
                            ).also { newlyCreatedEncKeys += it }
                        }
                        nextMap[spec.id] = entry
                    }
                    if (cancelled) {
                        newlyCreatedEncKeys.forEach { k -> runCatching { k.privateKey.close() } }
                        return@launch
                    }
                    val keptPrivateKeys = nextMap.values.mapTo(mutableSetOf()) { it.privateKey }
                    existingMap.values.forEach { old ->
                        if (old.privateKey !in keptPrivateKeys) {
                            runCatching { old.privateKey.close() }
                        }
                    }
                    previewEncKeysRef.current = nextMap
                    nextMap.values.toList().also { previewEncryptionKeys = it }
                } else {
                    previewEncKeysRef.current?.values?.forEach { old -> runCatching { old.privateKey.close() } }
                    previewEncKeysRef.current = null
                    previewEncryptionKeys = emptyList()
                    emptyList()
                }
                if (cancelled) return@launch

                val effectiveSigners = when {
                    draft.transportMode == OpenId4VpTransportMode.W3C_DC_API &&
                        draft.authMode == OpenId4VpRequestAuthMode.UNSIGNED -> emptyList()
                    draft.signers.isNotEmpty() -> draft.signers
                    else -> {
                        val kRef = defaultSignerKeyRef()
                        listOf(OpenId4VpSigningEntry("default_signer", kRef, defaultClientIdPrefix(kRef)))
                    }
                }
                val resMap = mutableMapOf<String, OpenId4VpClientIdResolution>()
                val resolvedIdentities = mutableListOf<VerifierIdentity>()
                val expectedHost = if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME) {
                    window.location.hostname
                } else {
                    null
                }

                for (entry in effectiveSigners) {
                    val resolved = resolveOpenId4VpSigningIdentity(
                        entry = entry,
                        expectedHost = expectedHost,
                        previewPlaceholderKey = previewPlaceholderKey,
                        importedKeys = importedKeys,
                        ephemeralKeys = ephemeralKeys,
                        poolStatuses = poolStatuses,
                        getBuiltInKey = { pid ->
                            val r = rt
                            if (r != null) {
                                try {
                                    r.getBuiltInCertifiedKey(pid)
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Error) {
                                    throw e
                                } catch (_: Exception) {
                                    null
                                }
                            } else {
                                null
                            }
                        },
                        previewOnly = true,
                    )
                    resMap[entry.id] = resolved.resolution
                    if (resolved.identity != null) {
                        resolvedIdentities += resolved.identity
                    }
                }
                if (cancelled) return@launch
                signerResolutions = resMap

                val firstError = resMap.values.firstNotNullOfOrNull { it.error }
                if (firstError != null) {
                    previewRequest = null
                    previewTranscriptHex = ""
                    previewError = firstError
                    return@launch
                }

                val nonce = "preview-nonce-${newUiId("n")}"
                val state = if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME && draft.includeState) {
                    "preview-state"
                } else {
                    null
                }
                val previewHttpsOrigin = if (window.location.origin.startsWith("https://", ignoreCase = true)) {
                    window.location.origin
                } else {
                    "https://${window.location.host.ifBlank { "verifier.example.org" }}"
                }
                val sampleResponseUri = if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME) {
                    "$previewHttpsOrigin/api/openid4vp/s/preview-session/response"
                } else {
                    null
                }
                val built = buildOpenId4VpAuthorizationRequest(
                    draft = draft,
                    dcqlQuery = dcql,
                    nonce = nonce,
                    state = state,
                    origin = window.location.origin,
                    responseUri = sampleResponseUri,
                    responseEncryptionKeys = activeEncKeys.map { key ->
                        OpenId4VpResponseEncryptionKeyMaterial(
                            publicKey = key.privateKey.publicKey,
                            kid = key.kid,
                            alg = key.alg,
                        )
                    },
                    signerIdentities = resolvedIdentities,
                )
                val transcriptHex = try {
                    val transcript = built.computeSessionTranscript(
                        origin = if (built.responseMode.isDcApi) window.location.origin else null,
                    )
                    Cbor.encode(transcript).toHex()
                } catch (_: Exception) {
                    ""
                }
                if (!cancelled) {
                    previewRequest = built
                    previewTranscriptHex = transcriptHex
                    previewError = ""
                }
            } catch (e: CancellationException) {
                newlyCreatedEncKeys.forEach { k ->
                    if (previewEncKeysRef.current?.values?.none { it.privateKey === k.privateKey } != false) {
                        runCatching { k.privateKey.close() }
                    }
                }
                throw e
            } catch (e: Error) {
                newlyCreatedEncKeys.forEach { k ->
                    if (previewEncKeysRef.current?.values?.none { it.privateKey === k.privateKey } != false) {
                        runCatching { k.privateKey.close() }
                    }
                }
                throw e
            } catch (e: Exception) {
                newlyCreatedEncKeys.forEach { k ->
                    if (previewEncKeysRef.current?.values?.none { it.privateKey === k.privateKey } != false) {
                        runCatching { k.privateKey.close() }
                    }
                }
                if (!cancelled) {
                    previewRequest = null
                    previewTranscriptHex = ""
                    previewError = e.message ?: e.toString()
                }
            }
        }
        onCleanup {
            cancelled = true
            job.cancel()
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

    suspend fun allocateLiveSessionMaterials(
        responseUri: String?,
        deferKeyRetirement: Boolean = false,
    ): OpenId4VpPreparedLiveSession {
        val rt = runtime
        val dcql = draftToDcqlQuery(draft)
        val encKeys = mutableListOf<OpenId4VpSessionEncryptionKey>()
        try {
            if (draft.encryptResponse) {
                require(draft.responseEncryptionKeys.isNotEmpty()) {
                    "At least one response encryption key is required when JWE encryption is enabled"
                }
                require(draft.responseEncryptionKeys.size <= MAX_OPENID4VP_ENCRYPTION_KEYS) {
                    "At most $MAX_OPENID4VP_ENCRYPTION_KEYS response encryption keys are supported"
                }
                for (spec in draft.responseEncryptionKeys) {
                    encKeys += OpenId4VpSessionEncryptionKey(
                        specId = spec.id,
                        kid = spec.kid.trim().takeIf { it.isNotEmpty() },
                        privateKey = createOpenId4VpEncryptionPrivateKey(spec.alg, spec.curve),
                        alg = spec.alg,
                    )
                }
            }
            val effectiveSigners = when {
                draft.transportMode == OpenId4VpTransportMode.W3C_DC_API &&
                    draft.authMode == OpenId4VpRequestAuthMode.UNSIGNED -> emptyList()
                draft.signers.isNotEmpty() -> draft.signers
                else -> {
                    val kRef = defaultSignerKeyRef()
                    listOf(OpenId4VpSigningEntry("default_signer", kRef, defaultClientIdPrefix(kRef)))
                }
            }
            val expectedHost = if (responseUri != null) window.location.hostname else null
            val resolvedIdentities = mutableListOf<VerifierIdentity>()
            val pendingConsumes = mutableListOf<Pair<String, CertifiedKey>>()
            val usedEphemeralIds = mutableSetOf<String>()

            for (entry in effectiveSigners) {
                if (entry.keyRef.startsWith("auto:")) {
                    usedEphemeralIds += entry.keyRef.removePrefix("auto:")
                }
                val resolved = resolveOpenId4VpSigningIdentity(
                    entry = entry,
                    expectedHost = expectedHost,
                    previewPlaceholderKey = null,
                    importedKeys = importedKeys,
                    ephemeralKeys = ephemeralKeysRef.current ?: ephemeralKeys,
                    poolStatuses = poolStatuses,
                    getBuiltInKey = { pid ->
                        rt?.let { r ->
                            try {
                                r.getBuiltInCertifiedKey(pid)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Error) {
                                throw e
                            } catch (_: Exception) {
                                null
                            }
                        }
                    },
                    previewOnly = false,
                )
                if (resolved.identity == null) {
                    throw IllegalStateException(resolved.resolution.error ?: "Unable to resolve signing key")
                }
                resolvedIdentities += resolved.identity
                resolved.pendingBuiltInConsume?.let { pendingConsumes += it }
            }

            val nonceBytes = ByteArray(24)
            Crypto.secureRandom.nextBytes(nonceBytes)
            val nonce = ByteString(nonceBytes).toBase64Url()
            val state = if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME && draft.includeState) {
                val stateBytes = ByteArray(16)
                Crypto.secureRandom.nextBytes(stateBytes)
                ByteString(stateBytes).toBase64Url()
            } else {
                null
            }

            val authReq = buildOpenId4VpAuthorizationRequest(
                draft = draft,
                dcqlQuery = dcql,
                nonce = nonce,
                state = state,
                origin = window.location.origin,
                responseUri = responseUri,
                responseEncryptionKeys = encKeys.map { key ->
                    OpenId4VpResponseEncryptionKeyMaterial(
                        publicKey = key.privateKey.publicKey,
                        kid = key.kid,
                        alg = key.alg,
                    )
                },
                signerIdentities = resolvedIdentities,
            )

            var retired = false
            val retireSigningKeys: suspend () -> Unit = {
                if (!retired) {
                    retired = true
                    if (rt != null && pendingConsumes.isNotEmpty()) {
                        pendingConsumes
                            .distinctBy { it.first to it.second.alias }
                            .forEach { (pid, certKey) ->
                                runCatching { rt.consumeCertifiedKey(pid, certKey) }
                            }
                        runCatching { refreshRuntimeState(rt, serverRoots) }
                    }
                    if (usedEphemeralIds.isNotEmpty()) {
                        runCatching { rotateAutoEphemeralKeys(usedEphemeralIds) }
                    }
                }
            }

            if (!deferKeyRetirement) {
                withContext(NonCancellable) {
                    retireSigningKeys()
                }
            }

            val primaryIdentity = resolvedIdentities.firstOrNull()
                ?: VerifierIdentity(
                    key = previewPlaceholderKey
                        ?: throw IllegalStateException("No placeholder identity"),
                    clientId = "unused",
                )
            return OpenId4VpPreparedLiveSession(
                authorizationRequest = authReq,
                signerIdentity = primaryIdentity,
                encryptionPrivateKeys = encKeys.toList(),
                releaseSigningKeys = if (deferKeyRetirement) retireSigningKeys else ({}),
            )
        } catch (e: CancellationException) {
            encKeys.forEach { k -> runCatching { k.privateKey.close() } }
            throw e
        } catch (e: Error) {
            encKeys.forEach { k -> runCatching { k.privateKey.close() } }
            throw e
        } catch (e: Exception) {
            encKeys.forEach { k -> runCatching { k.privateKey.close() } }
            throw e
        }
    }

    fun recordResultAndNavigate(res: OpenId4VpVerificationResult) {
        verificationResult = res
        invokeError = ""
        step = OpenId4VpWizardStep.RESULTS
        window.scrollTo(0.0, 0.0)
    }

    fun handleChangeDraft(next: OpenId4VpRequestDraft) {
        if (next.transportMode != draft.transportMode) {
            previewRequest = null
            previewTranscriptHex = ""
            previewError = ""
        }
        draft = next
        invokeError = ""
    }

    fun handleInvokeDcApi() {
        val rt = runtime ?: run {
            invokeError = "Verifier runtime is still initializing; please retry in a moment."
            return
        }
        isInvoking = true
        invokeError = ""
        mainScope.launch {
            var prepared: OpenId4VpPreparedLiveSession? = null
            try {
                val credentialsApi = window.navigator.asDynamic().credentials
                if (credentialsApi == null || credentialsApi.get == null) {
                    throw IllegalStateException(
                        "Digital Credentials API (navigator.credentials.get) is not supported in this browser."
                    )
                }

                prepared = allocateLiveSessionMaterials(responseUri = null)
                val dcApiReqObj = prepared.authorizationRequest.toDcApiRequest()
                val expectedProtocol = dcApiReqObj["protocol"]?.jsonPrimitive?.content
                    ?: prepared.authorizationRequest.dcApiProtocol
                val w3cObj = buildJsonObject {
                    putJsonObject("digital") {
                        putJsonArray("requests") {
                            add(dcApiReqObj)
                        }
                    }
                }
                val w3cJson = Json.encodeToString(JsonObject.serializer(), w3cObj)
                val digitalOpts = JSON.parse<dynamic>(w3cJson)

                val credPromise = credentialsApi.get(digitalOpts).unsafeCast<Promise<dynamic>>()
                val credResponse = credPromise.await()
                val rawData = credResponse.data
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
                val dataObj = when {
                    dataElement is JsonObject -> dataElement
                    else -> buildJsonObject { put("response", dataElement.jsonPrimitive.content) }
                }
                val rawProtocol = credResponse.protocol
                val protocol = if (rawProtocol != null && rawProtocol != undefined) {
                    rawProtocol.toString()
                } else {
                    expectedProtocol
                }

                recordResultAndNavigate(
                    verifyOpenId4VpDcApiResponse(
                        protocol = protocol,
                        responseData = dataObj,
                        authorizationRequest = prepared.authorizationRequest,
                        origin = window.location.origin,
                        responseEncryptionKeys = prepared.encryptionPrivateKeys,
                        requireApv = draft.requireApv,
                        trustManager = rt.trustManager,
                        documentTypeRepository = docTypeRepository,
                    )
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Throwable) {
                invokeError = e.message ?: e.toString()
            } finally {
                withContext(NonCancellable) {
                    prepared?.encryptionPrivateKeys?.forEach { k -> runCatching { k.privateKey.close() } }
                    isInvoking = false
                }
            }
        }
    }

    fun handleVerifyManualResponse(rawInput: String) {
        val rt = runtime
        val req = previewRequest ?: run {
            invokeError = previewError.ifEmpty { "No valid preview request available to verify against." }
            return
        }
        invokeError = ""
        val trimmed = rawInput.trim()
        val effectiveTrustManager = rt?.trustManager ?: CompositeTrustManager(emptyList(), "empty")
        mainScope.launch {
            try {
                require(trimmed.length <= 2 * 1024 * 1024) {
                    "Manual response payload exceeds 2 MiB limit"
                }
                val manualRes = if (trimmed.startsWith("{")) {
                    validateJsonNestingDepth(trimmed, MAX_OPENID4VP_JSON_NESTING_DEPTH)
                    val obj = Json.parseToJsonElement(trimmed).jsonObject
                    if (req.responseMode.isDirectPost) {
                        val map = buildMap {
                            obj.forEach { (k, v) ->
                                put(
                                    k,
                                    if (v is JsonPrimitive && v.isString) v.content else Json.encodeToString(JsonObject.serializer(), v.jsonObject),
                                )
                            }
                        }
                        verifyOpenId4VpDirectPostResponse(
                            params = map,
                            authorizationRequest = req,
                            responseEncryptionKeys = previewEncryptionKeys,
                            requireApv = draft.requireApv,
                            trustManager = effectiveTrustManager,
                            documentTypeRepository = docTypeRepository,
                        )
                    } else {
                        verifyOpenId4VpDcApiResponse(
                            protocol = req.dcApiProtocol,
                            responseData = obj,
                            authorizationRequest = req,
                            origin = window.location.origin,
                            responseEncryptionKeys = previewEncryptionKeys,
                            requireApv = draft.requireApv,
                            trustManager = effectiveTrustManager,
                            documentTypeRepository = docTypeRepository,
                        )
                    }
                } else if (trimmed.split('.').size == 5) {
                    if (req.responseMode.isDirectPost) {
                        verifyOpenId4VpDirectPostResponse(
                            params = mapOf("response" to trimmed),
                            authorizationRequest = req,
                            responseEncryptionKeys = previewEncryptionKeys,
                            requireApv = draft.requireApv,
                            trustManager = effectiveTrustManager,
                            documentTypeRepository = docTypeRepository,
                        )
                    } else {
                        verifyOpenId4VpDcApiResponse(
                            protocol = req.dcApiProtocol,
                            responseData = buildJsonObject { put("response", trimmed) },
                            authorizationRequest = req,
                            origin = window.location.origin,
                            responseEncryptionKeys = previewEncryptionKeys,
                            requireApv = draft.requireApv,
                            trustManager = effectiveTrustManager,
                            documentTypeRepository = docTypeRepository,
                        )
                    }
                } else {
                    val params = parseManualDirectPostFormParams(trimmed)
                    verifyOpenId4VpDirectPostResponse(
                        params = params,
                        authorizationRequest = req,
                        responseEncryptionKeys = previewEncryptionKeys,
                        requireApv = draft.requireApv,
                        trustManager = effectiveTrustManager,
                        documentTypeRepository = docTypeRepository,
                    )
                }
                recordResultAndNavigate(manualRes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (e: Exception) {
                invokeError = "Failed to verify manual response: ${e.message ?: e.toString()}"
            }
        }
    }

    fun pickSingleDoc(canned: SingleDocumentCannedRequest, preferSdJwt: Boolean) {
        val kRef = defaultSignerKeyRef()
        draft = singleDocCannedToOpenId4VpDraft(
            canned = canned,
            preferSdJwt = preferSdJwt,
            defaultKeyRef = kRef,
        ).copy(
            signers = listOf(OpenId4VpSigningEntry("default_signer", kRef, defaultClientIdPrefix(kRef)))
        )
        verificationResult = null
        mobileStep2Pane = "run"
        step = OpenId4VpWizardStep.WORKBENCH
    }

    fun pickMultiDoc(canned: MultiDocumentCannedRequest) {
        val kRef = defaultSignerKeyRef()
        draft = multiDocCannedToOpenId4VpDraft(
            canned = canned,
            defaultKeyRef = kRef,
        ).copy(
            signers = listOf(OpenId4VpSigningEntry("default_signer", kRef, defaultClientIdPrefix(kRef)))
        )
        verificationResult = null
        mobileStep2Pane = "run"
        step = OpenId4VpWizardStep.WORKBENCH
    }

    fun pickImported(rawInput: String) {
        val kRef = defaultSignerKeyRef()
        draft = importOpenId4VpInputToDraft(rawInput, defaultKeyRef = kRef).copy(
            signers = listOf(OpenId4VpSigningEntry("default_signer", kRef, defaultClientIdPrefix(kRef)))
        )
        verificationResult = null
        mobileStep2Pane = "run"
        step = OpenId4VpWizardStep.WORKBENCH
    }

    fun pickBlank() {
        val kRef = defaultSignerKeyRef()
        draft = OpenId4VpRequestDraft(
            credentials = emptyList(),
            signers = listOf(OpenId4VpSigningEntry("default_signer", kRef, defaultClientIdPrefix(kRef))),
        )
        verificationResult = null
        mobileStep2Pane = "configure"
        step = OpenId4VpWizardStep.WORKBENCH
    }

    val activeTrustEntriesCount = trustEntries.size + if (builtInTrustEnabled) builtInTrustEntries.size else 0
    val totalKeyCount = poolStatuses.count { it.browserSupported } + importedKeys.size + ephemeralKeys.size
    val isPhone = useIsCompactViewport(COMPACT_PHONE_BREAKPOINT_PX)

    // ---------- UI Layout ----------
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
                        +"OpenID4VP Verifier"
                    }
                    p {
                        css { fontSize = 13.px; color = Color(VerifierColors.SLATE_400); marginTop = 4.px }
                        +"Verify ISO mdoc, Longfellow ZKP, and SD-JWT VC presentations via W3C Digital Credentials API or URI Scheme."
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
                    Triple(OpenId4VpWizardStep.CATALOG, "1. Select Request", true),
                    Triple(OpenId4VpWizardStep.WORKBENCH, "2. Configure & Preview", true),
                    Triple(OpenId4VpWizardStep.RESULTS, "3. Results", verificationResult != null),
                ).forEach { (s, label, enabled) ->
                    val active = step == s
                    button {
                        key = s.name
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

        if (initError.isNotEmpty()) {
            div {
                css {
                    background = Color("#450a0a")
                    border = Border(1.px, LineStyle.solid, Color("#ef4444"))
                    borderRadius = 10.px
                    padding = 12.px
                    color = Color("#fecaca")
                    fontSize = 12.px
                }
                +"Initialization error: $initError"
            }
        }

        when (step) {
            OpenId4VpWizardStep.CATALOG -> {
                OpenId4VpSelectRequestStep {
                    this.docTypeRepository = docTypeRepository
                    this.onSelectSingleDoc = { canned, preferSdJwt -> pickSingleDoc(canned, preferSdJwt) }
                    this.onSelectMultiDoc = { multi -> pickMultiDoc(multi) }
                    this.onImportInput = { raw -> pickImported(raw) }
                    this.onCreateBlank = { pickBlank() }
                }
            }
            OpenId4VpWizardStep.WORKBENCH -> {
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
                                key = "oid4vp-mobile-pane-$paneId"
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
                    div {
                        css {
                            minWidth = 0.px
                            if (isPhone && mobileStep2Pane != "configure") {
                                display = None.none
                            }
                        }
                        OpenId4VpWorkbenchStep {
                            this.draft = draft
                            this.onChangeDraft = { next -> handleChangeDraft(next) }
                            this.docTypeRepository = docTypeRepository
                            this.poolStatuses = poolStatuses
                            this.importedKeys = importedKeys
                            this.ephemeralKeys = ephemeralKeys
                            this.signerResolutions = signerResolutions
                            this.trustedAuthorityOptions = trustedAuthorityOptions
                            this.onOpenReaderKeys = { showKeysModal = true }
                            this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                            this.onBackToCatalog = { step = OpenId4VpWizardStep.CATALOG }
                            this.onImportInput = { raw -> pickImported(raw) }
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
                        OpenId4VpPreviewPanel {
                            this.draft = draft
                            this.onChangeDraft = { next -> handleChangeDraft(next) }
                            this.previewRequest = previewRequest
                            this.previewTranscriptHex = previewTranscriptHex
                            this.previewError = previewError
                            this.dcApiAvailable = dcApiAvailable
                            this.isInvoking = isInvoking
                            this.invokeError = invokeError
                            this.onInvokeDcApi = { handleInvokeDcApi() }
                            this.onStartUriScheme = { showUriSchemeModal = true }
                            this.onShareShortLink = {
                                val encoded = encodeOpenId4VpTemplateToBase64Url(draft)
                                window.location.hash = "template=$encoded"
                                shortLinkTargetPath = "/verifier-openid4vp#template=$encoded"
                                showShortLinkModal = true
                            }
                            this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                            this.onVerifyManualResponse = { raw -> handleVerifyManualResponse(raw) }
                        }
                    }
                }
            }
            OpenId4VpWizardStep.RESULTS -> {
                OpenId4VpResultViewerPanel {
                    this.result = verificationResult
                    this.runtime = runtime
                    this.trustEntriesVersion = trustEntriesVersion
                    this.hasTrustedIssuers = activeTrustEntriesCount > 0
                    this.onOpenTrustedIssuers = { showTrustedIssuersModal = true }
                    this.onOpenX509Inspector = { pem -> openX509Inspector(pem) }
                    this.onBackToConfigure = { step = OpenId4VpWizardStep.WORKBENCH }
                }
            }
        }
    }

    OpenId4VpUriSchemeModal {
        this.isOpen = showUriSchemeModal
        this.draft = draft
        this.onPrepareRequest = { responseUri ->
            allocateLiveSessionMaterials(
                responseUri = responseUri,
                deferKeyRetirement = draft.uriRequestPassingMode == OpenId4VpUriRequestPassingMode.REQUEST_URI_POST,
            )
        }
        this.onResponseReceived = { params, finalAuthReq, encPrivKeys, trace ->
            showUriSchemeModal = false
            val rt = runtime
            mainScope.launch {
                try {
                    recordResultAndNavigate(
                        verifyOpenId4VpDirectPostResponse(
                            params = params,
                            authorizationRequest = finalAuthReq,
                            responseEncryptionKeys = encPrivKeys,
                            requireApv = draft.requireApv,
                            trustManager = rt?.trustManager ?: CompositeTrustManager(emptyList(), "empty"),
                            documentTypeRepository = docTypeRepository,
                            negotiationTrace = trace,
                        )
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (e: Exception) {
                    invokeError = e.message ?: e.toString()
                } finally {
                    withContext(NonCancellable) {
                        encPrivKeys.forEach { k -> runCatching { k.privateKey.close() } }
                    }
                }
            }
        }
        this.onClose = { showUriSchemeModal = false }
    }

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
                    rt.refreshPool(profileId)
                    refreshRuntimeState(rt, serverRoots)
                }
            }
        }
        this.onClearPool = { profileId ->
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    rt.clearPool(profileId)
                    refreshRuntimeState(rt, serverRoots)
                }
            }
        }
        this.onAddImportedKey = { item ->
            importedKeys = importedKeys + item
        }
        this.onRemoveImportedKey = { id ->
            val removed = importedKeys.filter { it.id == id }
            importedKeys = importedKeys.filterNot { it.id == id }
            removed.forEach { runCatching { it.privateKey.close() } }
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
                    val leaf = target.certChain.certificates.firstOrNull()
                    val rotated = generateSelfSignedReaderKey(
                        id = target.id,
                        label = target.label,
                        algorithm = target.algorithm,
                        subjectCn = leaf?.subject?.commonName ?: "Multipaz Single-Use Reader",
                        autoRotate = target.autoRotate,
                        dnsName = leaf?.subjectAlternativeNameDnsNames?.firstOrNull(),
                    )
                    ephemeralKeys = ephemeralKeys.map { if (it.id == id) rotated else it }
                    runCatching { target.privateKey.close() }
                }
            }
        }
        this.onRemoveEphemeralKey = { id ->
            val removed = ephemeralKeys.filter { it.id == id }
            ephemeralKeys = ephemeralKeys.filterNot { it.id == id }
            removed.forEach { runCatching { it.privateKey.close() } }
        }
        this.onOpenX509Inspector = { pem -> openX509Inspector(pem) }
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
                    builtInTrustCoordinator.sync { target -> rt.setBuiltInTrustedIssuers(target) }
                    trustEntriesVersion += 1
                }
            }
        }
        this.entries = trustEntries
        this.onEntriesChanged = {
            val rt = runtime
            if (rt != null) {
                mainScope.launch {
                    trustEntries = rt.userTrustManager.getEntries()
                    trustEntriesVersion += 1
                }
            }
        }
        this.onOpenX509Inspector = { pem -> openX509Inspector(pem) }
    }

    ShortLinkModalComponent {
        this.isOpen = showShortLinkModal
        this.onClose = { showShortLinkModal = false }
        this.targetPath = shortLinkTargetPath
    }
}
