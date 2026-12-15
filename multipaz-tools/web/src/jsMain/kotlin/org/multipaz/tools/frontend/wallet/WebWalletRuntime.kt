@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.wallet

import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1String
import org.multipaz.asn1.ASN1StringTag
import org.multipaz.asn1.OID
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.prompt.ShowConsentPromptFn
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.WebStorage
import org.multipaz.tools.frontend.createSigningPrivateKey
import org.multipaz.tools.frontend.parsePrivateKeyWithPublicKey
import org.multipaz.tools.frontend.verifier.ReaderRootSummaryDto
import org.multipaz.tools.frontend.verifier.VerifierRuntime
import org.multipaz.tools.frontend.verifier.createVerifierDocTypeRepository
import org.multipaz.tools.frontend.verifier.keyDisplayLabel
import org.multipaz.tools.frontend.verifier.parseX509CertChainFromInput
import org.multipaz.tools.frontend.verifyPrivateKeyMatchesPublicKey
import org.multipaz.trustmanagement.CompositeTrustManager
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.toHex
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import kotlin.js.js
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Origin-local IndexedDB database name used exclusively by the opt-in Web Wallet (`/wallet`).
 */
const val WALLET_DB_NAME = "MultipazWebWallet"

/**
 * Origin of the active test issuer key used to sign self-signed credentials inside the Web Wallet.
 */
enum class WalletIacaMode {
    BUILT_IN,
    LOCAL_GENERATED,
    CUSTOM_IMPORTED,
}

/**
 * Summary of the currently configured Web Wallet IACA keypair (safe to render in React state).
 */
data class WalletIacaSummary(
    val mode: WalletIacaMode,
    val displayName: String,
    val subjectName: String,
    val algorithmLabel: String,
    val skiHex: String,
    val sha256FingerprintHex: String,
    val certPem: String,
    val certChainCount: Int,
    val validFromEpochSeconds: Long,
    val validUntilEpochSeconds: Long,
)

/**
 * Summary of a reader root CA entry trusted by the Web Wallet during presentment consent checks.
 */
data class WalletReaderRootEntry(
    val id: String,
    val displayName: String,
    val subjectName: String,
    val algorithmLabel: String,
    val certPem: String,
    val sha256FingerprintHex: String,
    val builtIn: Boolean,
    val testOnly: Boolean,
)

/**
 * Client-side runtime holding the opt-in Web Wallet's [DocumentStore], [SoftwareSecureArea],
 * active test IACA keypair, reader trust roots, and helpers for issuance, presentment, and wipe.
 *
 * This runtime must ONLY be constructed when the user has explicitly opted in (or in unit tests
 * using an injected [org.multipaz.storage.ephemeral.EphemeralStorage]), guaranteeing zero IndexedDB
 * initialization when `/wallet` is disabled.
 */
class WebWalletRuntime private constructor(
    val storage: Storage,
    val secureArea: SoftwareSecureArea,
    val documentStore: DocumentStore,
    val documentTypeRepository: DocumentTypeRepository,
    val zkSystemRepository: ZkSystemRepository,
    val transactionDataRendererRepository: TransactionDataRendererRepository,
    private val configTable: StorageTable,
    private val readerTrustTable: StorageTable,
) {
    private val builtInReaderTrustManager = ConfigurableTrustManager(
        identifier = "webwallet_builtin_reader_roots",
        entries = emptyList(),
    )
    private val customReaderTrustManager = ConfigurableTrustManager(
        identifier = "webwallet_custom_reader_roots",
        entries = emptyList(),
    )
    val readerTrustManager = CompositeTrustManager(
        listOf(builtInReaderTrustManager, customReaderTrustManager)
    )

    private var activeIacaMode: WalletIacaMode = WalletIacaMode.BUILT_IN
    private var activeIacaDisplayName: String = BuiltInToolsIaca.DISPLAY_NAME
    private var activeOwnedPrivateKey: PrivateKey? = null
    private var activeIacaAsymmetricKey: AsymmetricKey.X509Certified = BuiltInToolsIaca.asymmetricKey
    private var cachedIacaSummary: WalletIacaSummary? = null

    private var cachedBuiltInReaderEntries: List<WalletReaderRootEntry> = emptyList()
    private var cachedCustomReaderEntries: List<WalletReaderRootEntry> = emptyList()

    /**
     * Returns a UI summary of the active IACA keypair.
     */
    fun getActiveIacaSummary(): WalletIacaSummary =
        cachedIacaSummary ?: buildSyncFallbackSummary()

    private fun buildSyncFallbackSummary(): WalletIacaSummary {
        val leaf = activeIacaAsymmetricKey.certChain.certificates.first()
        return WalletIacaSummary(
            mode = activeIacaMode,
            displayName = activeIacaDisplayName,
            subjectName = leaf.subject.name,
            algorithmLabel = keyDisplayLabel(leaf.publicKey),
            skiHex = leaf.subjectKeyIdentifier?.toHex() ?: "",
            sha256FingerprintHex = "",
            certPem = certChainToPem(activeIacaAsymmetricKey.certChain),
            certChainCount = activeIacaAsymmetricKey.certChain.certificates.size,
            validFromEpochSeconds = leaf.validityNotBefore.epochSeconds,
            validUntilEpochSeconds = leaf.validityNotAfter.epochSeconds,
        )
    }

    private suspend fun rebuildIacaSummary(): WalletIacaSummary {
        val leaf = activeIacaAsymmetricKey.certChain.certificates.first()
        val skiHex = leaf.subjectKeyIdentifier?.toHex() ?: ""
        val digestHex = Crypto.digest(Algorithm.SHA256, leaf.encoded.toByteArray()).toHex()
        val summary = WalletIacaSummary(
            mode = activeIacaMode,
            displayName = activeIacaDisplayName,
            subjectName = leaf.subject.name,
            algorithmLabel = keyDisplayLabel(leaf.publicKey),
            skiHex = skiHex,
            sha256FingerprintHex = digestHex,
            certPem = certChainToPem(activeIacaAsymmetricKey.certChain),
            certChainCount = activeIacaAsymmetricKey.certChain.certificates.size,
            validFromEpochSeconds = leaf.validityNotBefore.epochSeconds,
            validUntilEpochSeconds = leaf.validityNotAfter.epochSeconds,
        )
        cachedIacaSummary = summary
        return summary
    }

    /**
     * Returns the active [AsymmetricKey.X509Certified] used to sign newly minted Document Signer keys.
     */
    fun getActiveIacaKey(): AsymmetricKey.X509Certified = activeIacaAsymmetricKey

    /**
     * Returns all currently loaded reader root trust points (built-in plus user-imported).
     */
    fun getReaderRootEntries(): List<WalletReaderRootEntry> =
        cachedBuiltInReaderEntries + cachedCustomReaderEntries

    /**
     * Fetches built-in `tools.multipaz.org` reader roots from the server and refreshes trust state.
     */
    suspend fun refreshBuiltInReaderRoots() {
        applyBuiltInReaderRoots(VerifierRuntime.fetchServerReaderRoots())
    }

    /**
     * Resets the active issuer authority back to the built-in P-384 `"Multipaz Tools IACA"`.
     */
    suspend fun resetToBuiltInIaca() {
        closeOwnedPrivateKey()
        activeIacaMode = WalletIacaMode.BUILT_IN
        activeIacaDisplayName = BuiltInToolsIaca.DISPLAY_NAME
        activeIacaAsymmetricKey = BuiltInToolsIaca.asymmetricKey
        configTable.delete(KEY_ACTIVE_IACA)
        rebuildIacaSummary()
    }

    /**
     * Signing algorithms supported by the Web Wallet's [SoftwareSecureArea] for credential device keys.
     */
    val supportedDeviceKeyAlgorithms: Set<Algorithm>
        get() = secureArea.supportedAlgorithms.toSet()

    /**
     * Generates a fresh local P-384 test IACA keypair inside the browser and persists it in storage.
     */
    suspend fun generateLocalP384Iaca(
        displayName: String = "Browser Generated Test IACA",
        now: Instant = Clock.System.now(),
    ): WalletIacaSummary = generateLocalIaca(
        displayName = displayName,
        algorithm = Algorithm.ESP384,
        now = now,
    )

    /**
     * Generates a fresh local test IACA keypair using [algorithm] (EC, ML-DSA, or PQ/T hybrid
     * signing) inside the browser and persists it in storage.
     */
    suspend fun generateLocalIaca(
        displayName: String = "Browser Generated Test IACA",
        algorithm: Algorithm = Algorithm.ESP384,
        now: Instant = Clock.System.now(),
    ): WalletIacaSummary {
        require(algorithm.isSigning) {
            "IACA algorithm must be a signing algorithm, got ${algorithm.name}"
        }
        val cleanName = displayName.trim().ifEmpty { "Browser Generated Test IACA" }
        require(cleanName.none { it.code < 0x20 || it.code == 0x7F }) {
            "IACA display name must not contain control characters"
        }
        val subjectName = X500Name(
            mapOf(
                OID.COMMON_NAME.oid to ASN1String(cleanName, ASN1StringTag.UTF8_STRING.tag),
                OID.ORGANIZATION_NAME.oid to ASN1String("Multipaz Tools", ASN1StringTag.UTF8_STRING.tag),
                OID.COUNTRY_NAME.oid to ASN1String("US", ASN1StringTag.PRINTABLE_STRING.tag),
            )
        )
        val privateKey = createSigningPrivateKey(algorithm)
        var transferredOwnership = false
        try {
            val validFrom = now - 1.days
            val validUntil = now + 3650.days
            val cert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.anonymous(privateKey, algorithm),
                subject = subjectName,
                serial = ASN1Integer.fromRandom(128),
                validFrom = validFrom,
                validUntil = validUntil,
                issuerAltNameUrl = "https://tools.multipaz.org/wallet",
            )
            val chain = X509CertChain(listOf(cert))
            persistAndActivateIaca(
                mode = WalletIacaMode.LOCAL_GENERATED,
                displayName = cleanName,
                certChain = chain,
                privateKey = privateKey,
            )
            transferredOwnership = true
            return rebuildIacaSummary()
        } finally {
            if (!transferredOwnership) {
                privateKey.close()
            }
        }
    }

    /**
     * Validates and persists a user-supplied custom IACA certificate chain + PEM or JWK private key.
     *
     * Verifies cryptographically that [privateKeyPem] matches the leaf certificate's public key
     * before persisting.
     *
     * @throws IllegalArgumentException if parsing fails or the key does not match the certificate.
     */
    suspend fun importCustomIacaPem(
        certChainInput: String,
        privateKeyPem: String,
        displayName: String? = null,
    ): WalletIacaSummary {
        val certChain = parseX509CertChainFromInput(certChainInput)
        val leafCert = certChain.certificates.firstOrNull()
            ?: throw IllegalArgumentException("Certificate chain must contain at least one X.509 certificate")
        val trimmedKeyPem = privateKeyPem.trim()
        require(trimmedKeyPem.isNotEmpty()) { "Private key PEM or JWK must not be empty" }

        val privateKey = parsePrivateKeyWithPublicKey(trimmedKeyPem, leafCert.publicKey)
        var transferredOwnership = false
        try {
            verifyPrivateKeyMatchesPublicKey(
                privateKey = privateKey,
                expectedPublicKey = leafCert.publicKey,
                requireSigning = true,
            )
            val resolvedName = displayName?.trim()?.takeIf { it.isNotEmpty() }
                ?: extractCommonName(leafCert.subject.name)
                ?: leafCert.subject.name
            persistAndActivateIaca(
                mode = WalletIacaMode.CUSTOM_IMPORTED,
                displayName = resolvedName,
                certChain = certChain,
                privateKey = privateKey,
            )
            transferredOwnership = true
            return rebuildIacaSummary()
        } finally {
            if (!transferredOwnership) {
                privateKey.close()
            }
        }
    }

    /**
     * Validates and persists a user-supplied PKCS#12 IACA keypair.
     */
    suspend fun importCustomIacaPkcs12(
        pkcs12: Pkcs12,
        displayName: String? = null,
    ): WalletIacaSummary {
        val leafCert = pkcs12.certChain.certificates.firstOrNull()
            ?: throw IllegalArgumentException("PKCS#12 container has no certificate")
        val privateKeyCopy = pkcs12.privateKey.duplicate()
        var transferredOwnership = false
        try {
            verifyPrivateKeyMatchesPublicKey(
                privateKey = privateKeyCopy,
                expectedPublicKey = leafCert.publicKey,
                requireSigning = true,
            )
            val resolvedName = displayName?.trim()?.takeIf { it.isNotEmpty() }
                ?: extractCommonName(leafCert.subject.name)
                ?: leafCert.subject.name
            persistAndActivateIaca(
                mode = WalletIacaMode.CUSTOM_IMPORTED,
                displayName = resolvedName,
                certChain = pkcs12.certChain,
                privateKey = privateKeyCopy,
            )
            transferredOwnership = true
            return rebuildIacaSummary()
        } finally {
            if (!transferredOwnership) {
                privateKeyCopy.close()
            }
        }
    }

    /**
     * Imports a user-supplied trusted verifier/reader root X.509 certificate and persists it in storage.
     */
    suspend fun addCustomReaderRoot(
        certInput: String,
        displayName: String? = null,
    ): WalletReaderRootEntry {
        val chain = parseX509CertChainFromInput(certInput)
        val leafCert = chain.certificates.first()
        val resolvedName = displayName?.trim()?.takeIf { it.isNotEmpty() }
            ?: extractCommonName(leafCert.subject.name)
            ?: leafCert.subject.name
        val recordJson = Json.encodeToString(
            buildJsonObject {
                put("displayName", resolvedName)
                put("certPem", leafCert.toPem())
            }
        )
        val key = readerTrustTable.insert(
            key = null,
            data = ByteString(recordJson.encodeToByteArray()),
        )
        reloadCustomReaderRoots()
        return cachedCustomReaderEntries.firstOrNull { it.id == key }
            ?: toReaderRootEntry(
                id = key,
                displayName = resolvedName,
                cert = leafCert,
                builtIn = false,
                testOnly = true,
            )
    }

    /**
     * Deletes a custom user-imported reader root certificate by storage key.
     */
    suspend fun removeCustomReaderRoot(id: String) {
        readerTrustTable.delete(id)
        reloadCustomReaderRoots()
    }

    /**
     * Resolves requester trust by verifying each [org.multipaz.request.RequesterIdentity]
     * certificate chain against both built-in `tools.multipaz.org` reader roots and user-imported
     * reader roots.
     */
    suspend fun resolveReaderTrust(
        requester: Requester,
        now: Instant = Clock.System.now(),
    ): TrustedRequesterIdentity? {
        for (identity in requester.requesterIdentities) {
            val certs = identity.certChain.certificates
            if (certs.isEmpty()) continue
            val trustResult = readerTrustManager.verify(chain = certs, atTime = now)
            if (trustResult.isTrusted) {
                val metadata = trustResult.trustPoints.firstOrNull()?.metadata
                    ?: TrustMetadata(displayName = extractCommonName(certs.first().subject.name))
                return TrustedRequesterIdentity(identity = identity, trustMetadata = metadata)
            }
        }
        return null
    }

    /**
     * Issues a new self-signed document using the active IACA keypair.
     */
    suspend fun issueDocument(
        documentType: org.multipaz.documenttype.DocumentType,
        issueMdoc: Boolean = documentType.mdocDocumentType != null,
        issueSdJwt: Boolean = documentType.jsonDocumentType != null,
        portraitBytes: ByteArray? = WebWalletCredentialIssuer.defaultPortraitBytes(),
        mdocDataElements: Map<Pair<String, String>, org.multipaz.cbor.DataItem> =
            WebWalletCredentialIssuer.buildDefaultMdocDataElements(documentType),
        jsonClaims: kotlinx.serialization.json.JsonObject =
            WebWalletCredentialIssuer.buildDefaultJsonClaims(documentType),
        displayNameOverride: String? = null,
        deviceKeyAlgorithm: Algorithm = Algorithm.ESP256,
        now: Instant = Clock.System.now(),
    ): Document = WebWalletCredentialIssuer.issueDocument(
        documentStore = documentStore,
        secureArea = secureArea,
        iacaKey = activeIacaAsymmetricKey,
        documentType = documentType,
        issueMdoc = issueMdoc,
        issueSdJwt = issueSdJwt,
        portraitBytes = portraitBytes,
        mdocDataElements = mdocDataElements,
        jsonClaims = jsonClaims,
        displayNameOverride = displayNameOverride,
        deviceKeyAlgorithm = deviceKeyAlgorithm,
        now = now,
    )

    /**
     * Seeds starter mDL + EU PID documents when the store is empty.
     */
    suspend fun ensureStarterDocuments(now: Instant = Clock.System.now()): List<Document> =
        WebWalletCredentialIssuer.issueStarterDocuments(
            documentStore = documentStore,
            secureArea = secureArea,
            iacaKey = activeIacaAsymmetricKey,
            now = now,
        )

    /**
     * Builds a configured [SimplePresentmentSource] wired with [showConsentPromptFn], all four
     * credential domains, [readerTrustManager], and supported [TransactionDataRendererRepository].
     */
    fun createPresentmentSource(
        showConsentPromptFn: ShowConsentPromptFn,
    ): SimplePresentmentSource = SimplePresentmentSource(
        documentStore = documentStore,
        documentTypeRepository = documentTypeRepository,
        zkSystemRepository = zkSystemRepository,
        resolveTrustFn = { requester -> resolveReaderTrust(requester) },
        transactionDataRendererRepository = transactionDataRendererRepository,
        showConsentPromptFn = showConsentPromptFn,
        domainsMdocSignature = listOf(WebWalletCredentialIssuer.DOMAIN_MDOC),
        domainsKeylessMdoc = listOf(WebWalletCredentialIssuer.DOMAIN_MDOC_KEYLESS),
        domainsKeyBoundSdJwt = listOf(WebWalletCredentialIssuer.DOMAIN_SDJWT),
        domainsKeylessSdJwt = listOf(WebWalletCredentialIssuer.DOMAIN_SDJWT_KEYLESS),
    )

    /**
     * Releases any owned private key material held in memory by this runtime.
     */
    fun close() {
        closeOwnedPrivateKey()
    }

    /**
     * Permanently deletes all Web Wallet documents, keys, custom IACA/trust configuration, and
     * origin-local IndexedDB storage (`MultipazWebWallet`), then resets the opt-in preference.
     */
    suspend fun wipeWallet() {
        withContext(NonCancellable) {
            closeOwnedPrivateKey()
            try {
                for (docId in documentStore.listDocumentIds()) {
                    try {
                        documentStore.deleteDocument(docId)
                    } catch (_: Exception) {
                    }
                }
            } catch (_: Exception) {
            }
            try {
                configTable.deleteAll()
            } catch (_: Exception) {
            }
            try {
                readerTrustTable.deleteAll()
            } catch (_: Exception) {
            }
            cachedCustomReaderEntries = emptyList()
            customReaderTrustManager.setEntries(emptyList())

            if (storage is WebStorage) {
                clearAndDeleteWalletIndexedDb(WALLET_DB_NAME)
            }
            WebWalletBridge.setWebWalletEnabled(false)
        }
    }

    private suspend fun persistAndActivateIaca(
        mode: WalletIacaMode,
        displayName: String,
        certChain: X509CertChain,
        privateKey: PrivateKey,
    ) {
        val json = Json.encodeToString(
            buildJsonObject {
                put("mode", mode.name)
                put("displayName", displayName)
                put("certChainPem", certChainToPem(certChain))
                put("privateKeyPem", privateKey.toPem())
            }
        )
        val encoded = json.encodeToByteString()
        if (configTable.get(KEY_ACTIVE_IACA) != null) {
            configTable.update(KEY_ACTIVE_IACA, encoded)
        } else {
            configTable.insert(KEY_ACTIVE_IACA, encoded)
        }
        closeOwnedPrivateKey()
        activeOwnedPrivateKey = privateKey
        activeIacaMode = mode
        activeIacaDisplayName = displayName
        activeIacaAsymmetricKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = certChain,
            privateKey = privateKey,
        )
    }

    private fun closeOwnedPrivateKey() {
        val key = activeOwnedPrivateKey
        activeOwnedPrivateKey = null
        if (key != null && !key.isDestroyed) {
            try {
                key.close()
            } catch (_: Exception) {
            }
        }
    }

    private suspend fun loadPersistedIaca() {
        val raw = configTable.get(KEY_ACTIVE_IACA) ?: return
        try {
            val obj = Json.parseToJsonElement(raw.toByteArray().decodeToString()).jsonObject
            val modeName = obj["mode"]?.jsonPrimitive?.contentOrNull
            val mode = WalletIacaMode.entries.firstOrNull { it.name == modeName } ?: return
            if (mode == WalletIacaMode.BUILT_IN) {
                return
            }
            val certChainPem = obj["certChainPem"]?.jsonPrimitive?.contentOrNull ?: return
            val privateKeyPem = obj["privateKeyPem"]?.jsonPrimitive?.contentOrNull ?: return
            val certChain = parseX509CertChainFromInput(certChainPem)
            val leaf = certChain.certificates.firstOrNull() ?: return
            val privKey = parsePrivateKeyWithPublicKey(privateKeyPem, leaf.publicKey)
            var transferred = false
            try {
                verifyPrivateKeyMatchesPublicKey(privKey, leaf.publicKey, requireSigning = true)
                val displayName = obj["displayName"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() }
                    ?: extractCommonName(leaf.subject.name)
                    ?: leaf.subject.name
                closeOwnedPrivateKey()
                activeOwnedPrivateKey = privKey
                activeIacaMode = mode
                activeIacaDisplayName = displayName
                activeIacaAsymmetricKey = AsymmetricKey.X509CertifiedExplicit(
                    certChain = certChain,
                    privateKey = privKey,
                )
                transferred = true
            } finally {
                if (!transferred) {
                    privKey.close()
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // Fall back to built-in P-384 IACA if persisted record was corrupted.
        }
    }

    private suspend fun reloadCustomReaderRoots() {
        val rows = readerTrustTable.enumerateWithData()
        val entries = mutableListOf<TrustEntryX509Cert>()
        val summaries = mutableListOf<WalletReaderRootEntry>()
        for ((key, data) in rows) {
            try {
                val obj = Json.parseToJsonElement(data.toByteArray().decodeToString()).jsonObject
                val certPem = obj["certPem"]?.jsonPrimitive?.contentOrNull ?: continue
                val cert = X509Cert.fromPem(certPem)
                val displayName = obj["displayName"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() }
                    ?: extractCommonName(cert.subject.name)
                    ?: cert.subject.name
                entries += TrustEntryX509Cert(
                    identifier = "custom_reader_$key",
                    metadata = TrustMetadata(
                        displayName = displayName,
                        testOnly = true,
                    ),
                    certificate = cert,
                )
                summaries += toReaderRootEntry(
                    id = key,
                    displayName = displayName,
                    cert = cert,
                    builtIn = false,
                    testOnly = true,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            }
        }
        customReaderTrustManager.setEntries(entries)
        cachedCustomReaderEntries = summaries
    }

    private suspend fun applyBuiltInReaderRoots(roots: List<ReaderRootSummaryDto>) {
        val entries = mutableListOf<TrustEntryX509Cert>()
        val summaries = mutableListOf<WalletReaderRootEntry>()
        for (summary in roots) {
            if (summary.certPem.isBlank()) continue
            try {
                val cert = X509Cert.fromPem(summary.certPem)
                entries += TrustEntryX509Cert(
                    identifier = "builtin_reader_${summary.id}",
                    metadata = TrustMetadata(
                        displayName = summary.displayName,
                        testOnly = true,
                    ),
                    certificate = cert,
                )
                summaries += toReaderRootEntry(
                    id = summary.id,
                    displayName = summary.displayName,
                    cert = cert,
                    builtIn = true,
                    testOnly = true,
                )
            } catch (_: Exception) {
            }
        }
        builtInReaderTrustManager.setEntries(entries)
        cachedBuiltInReaderEntries = summaries
    }

    companion object {
        private const val KEY_ACTIVE_IACA = "active_iaca"

        private val configTableSpec = StorageTableSpec(
            name = "wallet_config",
            supportPartitions = false,
            supportExpiration = false,
        )
        private val readerTrustTableSpec = StorageTableSpec(
            name = "wallet_reader_trust",
            supportPartitions = false,
            supportExpiration = false,
        )

        /**
         * Creates and initializes a [WebWalletRuntime] backed by [storage] (defaulting to
         * IndexedDB [WebStorage] with database name [WALLET_DB_NAME]), optionally pre-seeding
         * starter mDL and EU PID credentials when the store is empty.
         */
        suspend fun create(
            storage: Storage = WebStorage(WALLET_DB_NAME),
            seedStarterDocuments: Boolean = true,
            loadBuiltInReaderRoots: Boolean = true,
        ): WebWalletRuntime {
            val secureArea = SoftwareSecureArea.create(storage)
            val secureAreaRepository = SecureAreaRepository.Builder()
                .add(secureArea)
                .build()
            val documentStore = DocumentStore.Builder(
                storage = storage,
                secureAreaRepository = secureAreaRepository,
            ).build()
            val docTypeRepo = createVerifierDocTypeRepository()
            val zkSystemRepo = ZkSystemRepository().apply {
                add(LongfellowZkSystem().apply { addDefaultCircuits() })
            }
            val configTable = storage.getTable(configTableSpec)
            val readerTrustTable = storage.getTable(readerTrustTableSpec)
            val runtime = WebWalletRuntime(
                storage = storage,
                secureArea = secureArea,
                documentStore = documentStore,
                documentTypeRepository = docTypeRepo,
                zkSystemRepository = zkSystemRepo,
                transactionDataRendererRepository = createWalletTransactionDataRendererRepository(),
                configTable = configTable,
                readerTrustTable = readerTrustTable,
            )
            runtime.loadPersistedIaca()
            runtime.rebuildIacaSummary()
            runtime.reloadCustomReaderRoots()
            if (loadBuiltInReaderRoots) {
                try {
                    runtime.applyBuiltInReaderRoots(VerifierRuntime.fetchServerReaderRoots())
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                }
            }
            if (seedStarterDocuments && documentStore.listDocumentIds().isEmpty()) {
                runtime.ensureStarterDocuments()
            }
            return runtime
        }

        private suspend fun toReaderRootEntry(
            id: String,
            displayName: String,
            cert: X509Cert,
            builtIn: Boolean,
            testOnly: Boolean,
        ): WalletReaderRootEntry = WalletReaderRootEntry(
            id = id,
            displayName = displayName,
            subjectName = cert.subject.name,
            algorithmLabel = keyDisplayLabel(cert.publicKey),
            certPem = cert.toPem(),
            sha256FingerprintHex = Crypto.digest(Algorithm.SHA256, cert.encoded.toByteArray()).toHex(),
            builtIn = builtIn,
            testOnly = testOnly,
        )

        private fun certChainToPem(certChain: X509CertChain): String =
            certChain.certificates.joinToString("\n") { it.toPem().trimEnd() }
    }
}

private fun extractCommonName(dn: String): String? {
    val parts = dn.split(',')
    for (part in parts) {
        val trimmed = part.trim()
        if (trimmed.startsWith("CN=", ignoreCase = true)) {
            return trimmed.substring(3).trim().takeIf { it.isNotEmpty() }
        }
    }
    return null
}

private suspend fun clearAndDeleteWalletIndexedDb(dbName: String) {
    val supported = js("typeof window !== 'undefined' && !!window.indexedDB") as Boolean
    if (!supported) return
    suspendCoroutine { cont ->
        val resumed = CompletableDeferred<Unit>()
        fun finish() {
            if (resumed.complete(Unit)) {
                cont.resume(Unit)
            }
        }
        fun requestDeleteDatabase() {
            try {
                val delReq = window.asDynamic().indexedDB.deleteDatabase(dbName)
                delReq.onsuccess = { finish() }
                delReq.onerror = { finish() }
                delReq.onblocked = { finish() }
            } catch (_: Exception) {
                finish()
            }
        }
        try {
            val openReq = window.asDynamic().indexedDB.open(dbName)
            openReq.onsuccess = {
                val db = openReq.result
                try {
                    val names = db.objectStoreNames
                    val hasRecords = (names.contains("records") as? Boolean) == true
                    if (hasRecords) {
                        val tx = db.transaction(arrayOf("records"), "readwrite")
                        tx.objectStore("records").clear()
                        tx.oncomplete = {
                            try {
                                db.close()
                            } catch (_: Exception) {
                            }
                            requestDeleteDatabase()
                        }
                        tx.onerror = {
                            try {
                                db.close()
                            } catch (_: Exception) {
                            }
                            requestDeleteDatabase()
                        }
                    } else {
                        try {
                            db.close()
                        } catch (_: Exception) {
                        }
                        requestDeleteDatabase()
                    }
                } catch (_: Exception) {
                    try {
                        db.close()
                    } catch (_: Exception) {
                    }
                    requestDeleteDatabase()
                }
            }
            openReq.onerror = { requestDeleteDatabase() }
            openReq.onblocked = { requestDeleteDatabase() }
        } catch (_: Exception) {
            requestDeleteDatabase()
        }
    }
}
