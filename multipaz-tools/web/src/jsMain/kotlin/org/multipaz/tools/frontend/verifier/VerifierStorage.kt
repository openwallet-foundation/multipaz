@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import io.ktor.client.HttpClient
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.cbor.Cbor
import org.multipaz.certifiedkeys.CertifiedKey
import org.multipaz.certifiedkeys.CertifiedKeyManager
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.revocation.CachingRevocationChecker
import org.multipaz.revocation.RevocationAggregationResult
import org.multipaz.revocation.RevocationCheckResult
import org.multipaz.revocation.RevocationStatus
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.WebStorage
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.CompositeTrustManager
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntry
import org.multipaz.trustmanagement.TrustEntryVical
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.w3c.fetch.Headers
import org.w3c.fetch.RequestInit

data class BuiltInPoolStatus(
    val profileId: String,
    val displayName: String,
    val algorithm: Algorithm,
    val browserSupported: Boolean,
    val cachedKeyCount: Int,
    val nextExpiryEpochSeconds: Long?,
    val lastError: String?,
)

/**
 * Serializes updates to built-in trusted issuers so rapid UI toggles or concurrent initialization
 * always converge [ConfigurableTrustManager] to the latest desired entries and enabled state.
 */
internal class BuiltInTrustStateCoordinator {
    private val mutex = Mutex()
    private var latestEntries: List<TrustEntry> = emptyList()
    private var latestEnabled: Boolean = true

    fun setDesiredEntries(entries: List<TrustEntry>) {
        latestEntries = entries
    }

    fun setDesiredEnabled(enabled: Boolean) {
        latestEnabled = enabled
    }

    suspend fun sync(apply: suspend (List<TrustEntry>) -> Unit): List<TrustEntry> =
        mutex.withLock {
            val target = if (latestEnabled) latestEntries else emptyList()
            apply(target)
            target
        }
}

/**
 * Holds client-side persistent IndexedDB state (`WebStorage`) with safe fallback to
 * [EphemeralStorage], `SoftwareSecureArea`, 3 server-certified `CertifiedKeyManager` pools,
 * and client-side `TrustManager` (Trusted Issuers).
 */
class VerifierRuntime private constructor(
    val storage: Storage,
    val usingEphemeralFallback: Boolean,
    val secureArea: SoftwareSecureArea,
    val builtInTrustManager: ConfigurableTrustManager,
    val userTrustManager: TrustManager,
    val trustManager: CompositeTrustManager,
    val keyManagers: Map<String, CertifiedKeyManager>,
    private val serverRootCerts: MutableMap<String, X509Cert>,
) {
    private val previewCache = mutableMapOf<String, CertifiedKey>()
    internal val revocationArtifactStore = RevocationArtifactStore()
    val revocationChecker: CachingRevocationChecker = CachingRevocationChecker(
        storage = storage,
        httpClient = HttpClient(RevocationProxyHttpClientEngine(artifactStore = revocationArtifactStore)),
    )

    companion object {
        private const val DB_NAME = "MultipazToolsVerifier"
        private const val CERTIFIED_POOL_SIZE = 6
        internal const val MAX_TRUSTED_ISSUERS_RESPONSE_CHARS = 16 * 1024 * 1024
        internal const val MAX_TRUSTED_ISSUERS_ENTRIES = 500

        private val probeTableSpec = StorageTableSpec(
            name = "VerifierInitProbe",
            supportPartitions = false,
            supportExpiration = false,
        )

        val PROFILE_SPECS = listOf(
            Triple(KeyRefs.BUILTIN_P384, "p384", Algorithm.ESP384),
            Triple(KeyRefs.BUILTIN_ML_DSA_65, "mldsa65", Algorithm.ML_DSA_65),
            Triple(KeyRefs.BUILTIN_PQT, "pqt", Algorithm.ML_DSA_65_ES384),
        )

        fun isProfileSupportedByBrowser(profileId: String): Boolean = when (profileId) {
            "p384" -> EcCurve.P384 in Crypto.supportedCurves
            "mldsa65" -> Algorithm.ML_DSA_65 in Crypto.supportedMlDsaAlgorithms
            "pqt" -> Algorithm.ML_DSA_65_ES384 in Crypto.supportedHybridSigningAlgorithms
            else -> false
        }

        fun profileDisplayName(profileId: String): String = when (profileId) {
            "p384" -> "Classical EC (P-384)"
            "mldsa65" -> "Post-Quantum (ML-DSA-65)"
            "pqt" -> "Hybrid PQ/T (ML-DSA-65 + ES384)"
            else -> profileId
        }

        fun profileAlgorithm(profileId: String): Algorithm = when (profileId) {
            "p384" -> Algorithm.ESP384
            "mldsa65" -> Algorithm.ML_DSA_65
            "pqt" -> Algorithm.ML_DSA_65_ES384
            else -> throw IllegalArgumentException("Unknown profile: $profileId")
        }

        suspend fun initialize(): VerifierRuntime {
            var ephemeralFallback = false
            val storage: Storage = try {
                val webStorage = WebStorage(dbName = DB_NAME)
                // Probe IndexedDB availability so private-browsing failures fall back immediately
                webStorage.getTable(probeTableSpec)
                webStorage
            } catch (_: Throwable) {
                ephemeralFallback = true
                EphemeralStorage()
            }

            val secureArea = SoftwareSecureArea.create(storage)
            val builtInTrustManager = ConfigurableTrustManager(
                identifier = "verifier_builtin_issuers",
                entries = emptyList(),
            )
            val userTrustManager = TrustManager(storage = storage, identifier = "verifier_issuers")
            val trustManager = CompositeTrustManager(
                trustManagers = listOf(builtInTrustManager, userTrustManager),
                identifier = "verifier_composite_issuers",
            )

            val serverRootCerts = mutableMapOf<String, X509Cert>()
            val keyManagers = linkedMapOf<String, CertifiedKeyManager>()
            for ((_, profileId, alg) in PROFILE_SPECS) {
                if (isProfileSupportedByBrowser(profileId)) {
                    val settings = SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .build()
                    keyManagers[profileId] = CertifiedKeyManager(
                        secureArea = secureArea,
                        storage = storage,
                        numKeys = CERTIFIED_POOL_SIZE,
                        createKeySettings = settings,
                        tableName = "CertifiedKeys_$profileId",
                        certify = { attestations ->
                            certifyWithServer(
                                profileId = profileId,
                                expectedPublicKeys = attestations.map { it.publicKey },
                                serverRootCerts = serverRootCerts,
                            )
                        },
                    )
                }
            }

            return VerifierRuntime(
                storage = storage,
                usingEphemeralFallback = ephemeralFallback,
                secureArea = secureArea,
                builtInTrustManager = builtInTrustManager,
                userTrustManager = userTrustManager,
                trustManager = trustManager,
                keyManagers = keyManagers,
                serverRootCerts = serverRootCerts,
            )
        }

        private fun sanitizeHttpsUrl(raw: String?): String? {
            val trimmed = raw?.trim().orEmpty()
            if (trimmed.isEmpty()) return null
            if (!trimmed.lowercase().startsWith("https://")) return null
            if (trimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) return null
            val rest = trimmed.substring(8)
            val hostEnd = rest.indexOfAny(charArrayOf('/', '?', '#')).let { if (it >= 0) it else rest.length }
            val authority = rest.substring(0, hostEnd)
            if (authority.isEmpty() || authority.startsWith(".") || '@' in authority) {
                return null
            }
            return trimmed
        }

        private fun decodeBuiltInVicalBytes(raw: String): ByteArray {
            val compact = raw.filterNot { it.isWhitespace() }
            require(compact.isNotEmpty()) { "Empty VICAL" }
            val isHex = compact.length % 2 == 0 &&
                compact.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
            return when {
                isHex -> compact.fromHex().toByteArray()
                '-' in compact || '_' in compact -> compact.fromBase64Url().toByteArray()
                '+' in compact || '/' in compact -> compact.fromBase64().toByteArray()
                else -> try {
                    compact.fromBase64Url().toByteArray()
                } catch (_: Throwable) {
                    compact.fromBase64().toByteArray()
                }
            }
        }

        private fun JsonObject.optionalString(key: String): String? =
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

        internal suspend fun parseServerTrustedIssuersResponse(responseText: String): List<TrustEntry> {
            require(responseText.length <= MAX_TRUSTED_ISSUERS_RESPONSE_CHARS) {
                "Trusted issuers response exceeds maximum size"
            }
            validateJsonNestingDepth(responseText)
            val rootObj = Json.parseToJsonElement(responseText).jsonObject
            val arr = rootObj["trusted_issuers"]?.jsonArray
                ?: throw IllegalArgumentException("Server response missing 'trusted_issuers'")
            require(arr.size <= MAX_TRUSTED_ISSUERS_ENTRIES) {
                "Trusted issuers response exceeds maximum of $MAX_TRUSTED_ISSUERS_ENTRIES entries"
            }
            return arr.mapIndexedNotNull { idx, elem ->
                try {
                    val obj = elem.jsonObject
                    val displayName = obj.optionalString("display_name")?.trim()
                        ?.takeIf { it.isNotEmpty() } ?: return@mapIndexedNotNull null
                    val testOnlyEl = obj["test_only"]
                    val testOnly = when {
                        testOnlyEl == null || testOnlyEl is JsonNull -> false
                        testOnlyEl is JsonPrimitive && !testOnlyEl.isString &&
                            testOnlyEl.booleanOrNull != null -> testOnlyEl.booleanOrNull!!
                        else -> return@mapIndexedNotNull null
                    }
                    val metadata = TrustMetadata(
                        displayName = displayName,
                        displayIconUrl = sanitizeHttpsUrl(obj.optionalString("display_icon_url")),
                        privacyPolicyUrl = sanitizeHttpsUrl(obj.optionalString("privacy_policy_url")),
                        testOnly = testOnly,
                    )
                    val rawCert = obj.optionalString("certificate")
                    if (rawCert != null && rawCert.isBlank()) {
                        return@mapIndexedNotNull null
                    }
                    val rawVical = obj.optionalString("vical")
                    if (rawVical != null && rawVical.isBlank()) {
                        return@mapIndexedNotNull null
                    }
                    val certPem = rawCert?.trim()?.takeIf { it.isNotEmpty() }
                    val vicalRaw = rawVical?.trim()?.takeIf { it.isNotEmpty() }
                    when {
                        certPem != null && vicalRaw == null -> {
                            if (certPem.contains("PRIVATE KEY", ignoreCase = true)) {
                                return@mapIndexedNotNull null
                            }
                            val lines = certPem.lines()
                                .map { it.trim() }
                                .filter { it.isNotEmpty() && !it.startsWith("#") }
                            if (lines.size < 3 ||
                                lines.first() != "-----BEGIN CERTIFICATE-----" ||
                                lines.last() != "-----END CERTIFICATE-----" ||
                                lines.subList(1, lines.size - 1).any {
                                    it.startsWith("-----") ||
                                        it.contains("-----BEGIN ") ||
                                        it.contains("-----END ")
                                }
                            ) {
                                return@mapIndexedNotNull null
                            }
                            val cert = X509Cert.fromPem(certPem)
                            X509CertChain(listOf(cert)).validate(validateValidity = false, validateCaValidity = false)
                            val pubKey = cert.publicKey
                            val notBefore = cert.validityNotBefore
                            val notAfter = cert.validityNotAfter
                            if (notAfter < notBefore ||
                                cert.subjectKeyIdentifier == null ||
                                cert.basicConstraints?.first != true ||
                                X509KeyUsage.KEY_CERT_SIGN !in cert.keyUsage
                            ) {
                                return@mapIndexedNotNull null
                            }
                            if (cert.subject == cert.issuer) {
                                cert.verify(pubKey)
                            }
                            TrustEntryX509Cert(
                                identifier = "builtin_cert_$idx",
                                metadata = metadata,
                                certificate = cert,
                            )
                        }
                        vicalRaw != null && certPem == null -> {
                            val vicalBytes = decodeBuiltInVicalBytes(vicalRaw)
                            SignedVical.parse(encodedSignedVical = vicalBytes)
                            TrustEntryVical(
                                identifier = "builtin_vical_$idx",
                                metadata = metadata,
                                encodedSignedVical = ByteString(vicalBytes),
                            )
                        }
                        else -> null
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
            }
        }

        suspend fun fetchServerTrustedIssuers(): List<TrustEntry> {
            val response = window.fetch("/api/verifier/trusted-issuers").await()
            val text = response.text().await()
            if (!response.ok) {
                throw IllegalStateException("Failed to load built-in trusted issuers (HTTP ${response.status})")
            }
            return parseServerTrustedIssuersResponse(text)
        }

        suspend fun fetchServerReaderRoots(): List<ReaderRootSummaryDto> {
            val response = window.fetch("/api/verifier/reader-roots").await()
            val text = response.text().await()
            if (!response.ok) {
                throw IllegalStateException("Failed to load reader roots (HTTP ${response.status})")
            }
            val arr = Json.parseToJsonElement(text).jsonArray
            return arr.map { el ->
                val obj = el.jsonObject
                val rawPemUrl = obj["pemUrl"]?.jsonPrimitive?.content ?: ""
                val rawDerUrl = obj["derUrl"]?.jsonPrimitive?.content ?: ""
                ReaderRootSummaryDto(
                    id = obj["id"]?.jsonPrimitive?.content ?: "",
                    displayName = obj["displayName"]?.jsonPrimitive?.content ?: "",
                    algorithm = obj["algorithm"]?.jsonPrimitive?.content ?: "",
                    subject = obj["subject"]?.jsonPrimitive?.content ?: "",
                    notBeforeEpochSeconds = obj["notBeforeEpochSeconds"]?.jsonPrimitive?.longOrNull ?: 0L,
                    notAfterEpochSeconds = obj["notAfterEpochSeconds"]?.jsonPrimitive?.longOrNull ?: 0L,
                    sha256Fingerprint = obj["sha256Fingerprint"]?.jsonPrimitive?.content ?: "",
                    pemUrl = if (isSafeReaderRootUrl(rawPemUrl)) rawPemUrl else "",
                    derUrl = if (isSafeReaderRootUrl(rawDerUrl)) rawDerUrl else "",
                    certPem = obj["certPem"]?.jsonPrimitive?.content ?: "",
                )
            }
        }

        internal suspend fun validateCertifyKeysResponse(
            responseText: String,
            profileId: String,
            expectedPublicKeys: List<PublicKey>,
            expectedRootCert: X509Cert,
            now: Instant = Clock.System.now(),
        ): List<X509CertChain> {
            val obj = Json.parseToJsonElement(responseText).jsonObject
            val returnedProfile = obj["profile"]?.jsonPrimitive?.content
            require(returnedProfile == profileId) {
                "Server returned profile '$returnedProfile' for requested profile '$profileId'"
            }
            val chainElems = obj["certChains"]?.jsonArray
                ?: throw IllegalArgumentException("Server response missing 'certChains'")
            require(chainElems.size == expectedPublicKeys.size) {
                "Server returned ${chainElems.size} certificate chains for ${expectedPublicKeys.size} keys"
            }
            return chainElems.mapIndexed { idx, chainElem ->
                val certs = chainElem.jsonArray.map { certStr ->
                    X509Cert(certStr.jsonPrimitive.content.fromBase64Url())
                }
                require(certs.isNotEmpty()) {
                    "Server returned empty certificate chain at index $idx"
                }
                val chain = X509CertChain(certs)
                chain.validate(validateAt = now)
                require(certs.first().publicKey == expectedPublicKeys[idx]) {
                    "Certified leaf certificate public key does not match requested key at index $idx"
                }
                require(certs.last().encoded == expectedRootCert.encoded) {
                    "Certified chain root does not match expected server root CA for profile '$profileId'"
                }
                chain
            }
        }

        private suspend fun certifyWithServer(
            profileId: String,
            expectedPublicKeys: List<PublicKey>,
            serverRootCerts: MutableMap<String, X509Cert>,
        ): List<X509CertChain> {
            val expectedRootCert = serverRootCerts[profileId] ?: run {
                val fetched = try {
                    fetchServerReaderRoots()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (e: Throwable) {
                    throw IllegalStateException(
                        "Failed to load server reader root CA for profile '$profileId'; refusing unpinned certification",
                        e,
                    )
                }
                for (root in fetched) {
                    if (root.id.isNotBlank() && root.certPem.isNotBlank()) {
                        try {
                            serverRootCerts[root.id] = X509Cert.fromPem(root.certPem)
                        } catch (_: Throwable) {
                        }
                    }
                }
                serverRootCerts[profileId]
                    ?: throw IllegalStateException(
                        "Server reader root CA for profile '$profileId' is unavailable; refusing unpinned certification"
                    )
            }

            val publicKeyBytesList = expectedPublicKeys.map {
                Cbor.encode(it.toCoseKey().toDataItem()).toBase64Url()
            }
            val reqJson = Json.encodeToString(
                JsonObject.serializer(),
                buildJsonObject {
                    put("profile", profileId)
                    putJsonArray("publicKeys") {
                        publicKeyBytesList.forEach { add(it) }
                    }
                }
            )
            val init = js("({})").unsafeCast<RequestInit>()
            init.method = "POST"
            init.headers = Headers().apply { append("Content-Type", "application/json") }
            init.body = reqJson

            val response = window.fetch("/api/verifier/certify-keys", init).await()
            val text = response.text().await()
            if (!response.ok) {
                val parsedErr = try {
                    Json.parseToJsonElement(text).jsonObject["error"]?.jsonPrimitive?.content
                } catch (_: Throwable) {
                    null
                }
                throw IllegalStateException(parsedErr ?: "Certification failed (HTTP ${response.status})")
            }
            return validateCertifyKeysResponse(
                responseText = text,
                profileId = profileId,
                expectedPublicKeys = expectedPublicKeys,
                expectedRootCert = expectedRootCert,
            )
        }
    }

    fun cacheServerRoots(roots: List<ReaderRootSummaryDto>) {
        for (root in roots) {
            if (root.id.isNotBlank() && root.certPem.isNotBlank()) {
                try {
                    serverRootCerts[root.id] = X509Cert.fromPem(root.certPem)
                } catch (_: Throwable) {
                }
            }
        }
    }

    suspend fun setBuiltInTrustedIssuers(entries: List<TrustEntry>) {
        builtInTrustManager.setEntries(entries)
    }

    /**
     * Gets an [AsymmetricKey.X509CertifiedSecureAreaBased] from a built-in pool.
     *
     * Note: [getKey] does NOT mark the key as used; only call [consumeCertifiedKey] during
     * live request transmission so Screen 2 previews never burn keys.
     */
    suspend fun getBuiltInCertifiedKey(profileId: String): Pair<AsymmetricKey.X509CertifiedSecureAreaBased, CertifiedKey> {
        val manager = keyManagers[profileId]
            ?: throw IllegalStateException(
                "Profile '$profileId' is not supported by this browser's WebCrypto implementation"
            )
        val certifiedKey = manager.getKey()
        previewCache[profileId] = certifiedKey
        val asymmetricKey = AsymmetricKey.X509CertifiedSecureAreaBased(
            certChain = certifiedKey.certChain,
            secureArea = secureArea,
            keyInfo = certifiedKey.keyInfo,
            algorithm = profileAlgorithm(profileId),
        )
        return asymmetricKey to certifiedKey
    }

    /**
     * Marks a previously acquired built-in key as consumed after sending a live request.
     */
    suspend fun consumeCertifiedKey(profileId: String, certifiedKey: CertifiedKey) {
        val manager = keyManagers[profileId] ?: return
        manager.markKeyAsUsed(certifiedKey)
        previewCache.remove(profileId)
    }

    suspend fun refreshPool(profileId: String): Int {
        val manager = keyManagers[profileId] ?: return 0
        return manager.refreshKeys()
    }

    suspend fun clearPool(profileId: String) {
        previewCache.remove(profileId)
        val manager = keyManagers[profileId] ?: return
        manager.clearKeys()
    }

    suspend fun checkRevocation(
        revocationStatus: RevocationStatus,
        trustResult: TrustResult?,
        preferJwt: Boolean,
        bypassCache: Boolean = false,
    ): RevocationCheckResult {
        val trustedRoot = resolveTrustedIssuerRootCert(trustResult)
        return revocationChecker.check(
            revocationStatus = revocationStatus,
            issuerCert = trustedRoot,
            onlyTrusted = trustedRoot != null,
            bypassCache = bypassCache,
            preferJwt = preferJwt,
        )
    }

    suspend fun prefetchRevocationAggregation(
        aggregationUri: String,
        trustResult: TrustResult?,
        preferJwt: Boolean,
        bypassCache: Boolean = false,
    ): RevocationAggregationResult {
        val trustedRoot = resolveTrustedIssuerRootCert(trustResult)
        return revocationChecker.prefetchFromAggregationUri(
            aggregationUri = aggregationUri,
            issuerCert = trustedRoot,
            onlyTrusted = trustedRoot != null,
            bypassCache = bypassCache,
            preferJwt = preferJwt,
        )
    }

    internal fun getRevocationArtifacts(uris: Collection<String>): Map<String, RevocationFetchedArtifact> =
        revocationArtifactStore.getAll(uris)

    internal fun collectCapturedArtifacts(
        revocationStatus: RevocationStatus? = null,
        issuerAggregationUri: String? = null,
        prevState: LiveRevocationCheckState? = null,
        checkResult: RevocationCheckResult? = null,
        aggregationResult: RevocationAggregationResult? = null,
    ): Map<String, RevocationFetchedArtifact> {
        val uris = buildSet {
            revocationStatusUri(revocationStatus)?.let { add(it) }
            issuerAggregationUri?.takeIf { it.isNotBlank() }?.let { add(it) }
            checkResult?.aggregationUri?.takeIf { it.isNotBlank() }?.let { add(it) }
            prevState?.issuerAggregationUri?.takeIf { it.isNotBlank() }?.let { add(it) }
            prevState?.result?.aggregationUri?.takeIf { it.isNotBlank() }?.let { add(it) }
            prevState?.aggregationResult?.aggregationUri?.takeIf { it.isNotBlank() }?.let { add(it) }
            prevState?.aggregationResult?.listUris?.forEach { add(it) }
            aggregationResult?.aggregationUri?.takeIf { it.isNotBlank() }?.let { add(it) }
            aggregationResult?.listUris?.forEach { add(it) }
        }
        return prevState?.fetchedArtifacts.orEmpty() + getRevocationArtifacts(uris)
    }

    suspend fun clearRevocationCache() {
        revocationChecker.clearCache()
        revocationArtifactStore.clear()
    }

    suspend fun getPoolStatuses(
        serverRoots: List<ReaderRootSummaryDto>,
        lastErrors: Map<String, String> = emptyMap(),
    ): List<BuiltInPoolStatus> {
        return PROFILE_SPECS.map { (_, profileId, alg) ->
            val supported = isProfileSupportedByBrowser(profileId)
            val summary = serverRoots.find { it.id == profileId }
            val manager = keyManagers[profileId]
            val cachedKeys = if (supported && manager != null) {
                try {
                    manager.getCachedKeys()
                } catch (_: Throwable) {
                    emptyList()
                }
            } else {
                emptyList()
            }
            val cached = previewCache[profileId] ?: cachedKeys.firstOrNull()
            val expiry = cached?.certChain?.certificates?.firstOrNull()?.validityNotAfter?.epochSeconds
                ?: summary?.notAfterEpochSeconds
            BuiltInPoolStatus(
                profileId = profileId,
                displayName = summary?.displayName ?: profileDisplayName(profileId),
                algorithm = alg,
                browserSupported = supported,
                cachedKeyCount = cachedKeys.size,
                nextExpiryEpochSeconds = expiry,
                lastError = lastErrors[profileId],
            )
        }
    }
}
