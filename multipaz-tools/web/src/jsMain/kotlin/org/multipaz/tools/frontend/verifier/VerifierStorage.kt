@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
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
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.WebStorage
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.util.fromBase64Url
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
 * Holds client-side persistent IndexedDB state (`WebStorage`) with safe fallback to
 * [EphemeralStorage], `SoftwareSecureArea`, 3 server-certified `CertifiedKeyManager` pools,
 * client-side `TrustManager` (Trusted Issuers), and persistent transaction history.
 */
class VerifierRuntime private constructor(
    val storage: Storage,
    val usingEphemeralFallback: Boolean,
    val secureArea: SoftwareSecureArea,
    val trustManager: TrustManager,
    val keyManagers: Map<String, CertifiedKeyManager>,
) {
    private val previewCache = mutableMapOf<String, CertifiedKey>()

    companion object {
        private const val DB_NAME = "MultipazToolsVerifier"
        private const val CERTIFIED_POOL_SIZE = 6
        private const val MAX_LOG_ENTRIES = 100

        private val logTableSpec = StorageTableSpec(
            name = "VerifierTransactionLog",
            supportPartitions = false,
            supportExpiration = false,
        )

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
            val trustManager = TrustManager(storage = storage, identifier = "verifier_issuers")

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
                                publicKeyBytesList = attestations.map {
                                    Cbor.encode(it.publicKey.toCoseKey().toDataItem()).toBase64Url()
                                },
                            )
                        },
                    )
                }
            }

            return VerifierRuntime(
                storage = storage,
                usingEphemeralFallback = ephemeralFallback,
                secureArea = secureArea,
                trustManager = trustManager,
                keyManagers = keyManagers,
            )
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
                ReaderRootSummaryDto(
                    id = obj["id"]?.jsonPrimitive?.content ?: "",
                    displayName = obj["displayName"]?.jsonPrimitive?.content ?: "",
                    algorithm = obj["algorithm"]?.jsonPrimitive?.content ?: "",
                    subject = obj["subject"]?.jsonPrimitive?.content ?: "",
                    notBeforeEpochSeconds = obj["notBeforeEpochSeconds"]?.jsonPrimitive?.longOrNull ?: 0L,
                    notAfterEpochSeconds = obj["notAfterEpochSeconds"]?.jsonPrimitive?.longOrNull ?: 0L,
                    sha256Fingerprint = obj["sha256Fingerprint"]?.jsonPrimitive?.content ?: "",
                    pemUrl = obj["pemUrl"]?.jsonPrimitive?.content ?: "",
                    derUrl = obj["derUrl"]?.jsonPrimitive?.content ?: "",
                    certPem = obj["certPem"]?.jsonPrimitive?.content ?: "",
                )
            }
        }

        private suspend fun certifyWithServer(
            profileId: String,
            publicKeyBytesList: List<String>,
        ): List<X509CertChain> {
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
            val obj = Json.parseToJsonElement(text).jsonObject
            if (!response.ok) {
                val err = obj["error"]?.jsonPrimitive?.content
                    ?: "Certification failed (HTTP ${response.status})"
                throw IllegalStateException(err)
            }
            return obj["certChains"]!!.jsonArray.map { chainElem ->
                val certs = chainElem.jsonArray.map { certStr ->
                    X509Cert(ByteString(certStr.jsonPrimitive.content.fromBase64Url()))
                }
                X509CertChain(certs)
            }
        }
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

    suspend fun loadTransactionLog(): List<VerifierTransactionLogEntry> {
        val table = storage.getTable(logTableSpec)
        val entries = mutableListOf<VerifierTransactionLogEntry>()
        for ((_, data) in table.enumerateWithData()) {
            try {
                val obj = Json.parseToJsonElement(data.toByteArray().decodeToString()).jsonObject
                entries.add(transactionLogEntryFromJsonObject(obj))
            } catch (_: Throwable) {
                // Skip corrupt log record
            }
        }
        return entries.sortedByDescending { it.timestampEpochMs }
    }

    suspend fun appendTransactionLog(entry: VerifierTransactionLogEntry): List<VerifierTransactionLogEntry> {
        val table = storage.getTable(logTableSpec)
        val encoded = Json.encodeToString(JsonObject.serializer(), entry.toJsonObject())
        table.insert(key = entry.id, data = ByteString(encoded.encodeToByteArray()))
        val all = loadTransactionLog()
        if (all.size > MAX_LOG_ENTRIES) {
            all.drop(MAX_LOG_ENTRIES).forEach { stale ->
                try {
                    table.delete(key = stale.id)
                } catch (_: Throwable) {
                }
            }
            return all.take(MAX_LOG_ENTRIES)
        }
        return all
    }

    suspend fun deleteTransactionLogEntry(id: String): List<VerifierTransactionLogEntry> {
        val table = storage.getTable(logTableSpec)
        try {
            table.delete(key = id)
        } catch (_: Throwable) {
        }
        return loadTransactionLog()
    }

    suspend fun clearTransactionLog(): List<VerifierTransactionLogEntry> {
        val table = storage.getTable(logTableSpec)
        table.deleteAll()
        return emptyList()
    }
}
