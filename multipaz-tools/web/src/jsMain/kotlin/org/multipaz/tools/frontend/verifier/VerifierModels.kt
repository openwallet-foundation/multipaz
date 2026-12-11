@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.io.encoding.ExperimentalEncodingApi::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonArray
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.mdoc.request.AlternativeDataElementSet
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.ElementReference
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.TransactionsInfo
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.ZkRequest
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.request.buildDeviceRequestFromDcql
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.tools.frontend.decodeInputToBytes
import org.multipaz.trustmanagement.TrustEntry
import org.multipaz.trustmanagement.TrustEntryVical
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.utopia.knowntypes.addUtopiaTypes
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import kotlinx.coroutines.CancellationException
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Navigation steps in the ISO 18013-5 Verifier workflow.
 */
enum class VerifierStep {
    SELECT_REQUEST,
    CONFIGURE_REQUEST,
    RESULTS,
}

/**
 * Supported ISO 18013-7 and ISO 18013-5 retrieval protocols for this ISO 18013-5 verifier.
 */
enum class VerifierTransport(val id: String, val label: String) {
    ANNEX_C("annex_c", "Annex C (W3C DC API)"),
    ANNEX_A("annex_a", "Annex A (URI Scheme)"),
    PROXIMITY_BLE_READER_QR("proximity_ble_reader_qr", "Proximity BLE (Reader QR)"),
    PROXIMITY_BLE_DEVICE_QR("proximity_ble_device_qr", "Proximity BLE (Device QR)"),
}

/**
 * Selectable session encryption key-agreement algorithm option for Annex A and ISO 18013-5
 * proximity engagement, derived dynamically from browser-supported [EcCurve] entries.
 */
data class SessionEncryptionAlgorithmOption(
    val id: String,
    val curve: EcCurve,
    val displayName: String,
    val shortLabel: String,
    val browserSupported: Boolean,
)

/**
 * Returns all ISO 18013-5 key-agreement options ordered by preference, indicating whether
 * each option is supported by Web Crypto in the current browser.
 */
fun getSessionEncryptionAlgorithmOptions(): List<SessionEncryptionAlgorithmOption> {
    val supported = Crypto.supportedCurves
    return EcCurve.entries
        .filter { it.supportsKeyAgreement }
        .map { curve ->
            val (display, short) = when (curve) {
                EcCurve.P256 -> "ECDH P-256 (NIST P-256 — Default)" to "ECDH P-256"
                EcCurve.P384 -> "ECDH P-384 (NIST P-384)" to "ECDH P-384"
                EcCurve.P521 -> "ECDH P-521 (NIST P-521)" to "ECDH P-521"
                EcCurve.X25519 -> "ECDH X25519 (Curve25519)" to "ECDH X25519"
                EcCurve.X448 -> "ECDH X448 (Curve448)" to "ECDH X448"
                EcCurve.BRAINPOOLP256R1 -> "ECDH brainpoolP256r1" to "ECDH brainpoolP256r1"
                EcCurve.BRAINPOOLP320R1 -> "ECDH brainpoolP320r1" to "ECDH brainpoolP320r1"
                EcCurve.BRAINPOOLP384R1 -> "ECDH brainpoolP384r1" to "ECDH brainpoolP384r1"
                EcCurve.BRAINPOOLP512R1 -> "ECDH brainpoolP512r1" to "ECDH brainpoolP512r1"
                else -> "ECDH ${curve.jwkName}" to "ECDH ${curve.jwkName}"
            }
            SessionEncryptionAlgorithmOption(
                id = curve.name,
                curve = curve,
                displayName = display,
                shortLabel = short,
                browserSupported = curve in supported,
            )
        }
}

/**
 * Returns a compact label for [curve] suitable for modal header badges and summaries.
 */
fun sessionEncryptionShortLabel(curve: EcCurve): String =
    getSessionEncryptionAlgorithmOptions().find { it.curve == curve }?.shortLabel ?: "ECDH ${curve.jwkName}"

/**
 * UI theme palette matching tools.multipaz.org dark slate conventions.
 */
object VerifierColors {
    const val SLATE_950 = "#020617"
    const val SLATE_900 = "#0f172a"
    const val SLATE_800 = "#1e293b"
    const val SLATE_700 = "#334155"
    const val SLATE_600 = "#475569"
    const val SLATE_400 = "#94a3b8"
    const val SLATE_300 = "#cbd5e1"
    const val SLATE_100 = "#f1f5f9"
    const val BLUE_600 = "#2563eb"
    const val BLUE_500 = "#3b82f6"
    const val SKY_400 = "#38bdf8"
    const val EMERALD_400 = "#34d399"
    const val EMERALD_600 = "#059669"
    const val AMBER_400 = "#fbbf24"
    const val AMBER_500 = "#f59e0b"
    const val RED_400 = "#f87171"
    const val VIOLET_400 = "#a78bfa"
}

/**
 * Key reference identifier format:
 * - `"builtin:p384"`, `"builtin:mldsa65"`, `"builtin:pqt"`
 * - `"imported:<id>"`
 * - `"auto:<id>"`
 */
object KeyRefs {
    const val BUILTIN_P384 = "builtin:p384"
    const val BUILTIN_ML_DSA_65 = "builtin:mldsa65"
    const val BUILTIN_PQT = "builtin:pqt"

    fun imported(id: String): String = "imported:$id"
    fun auto(id: String): String = "auto:$id"
}

data class ReaderRootSummaryDto(
    val id: String,
    val displayName: String,
    val algorithm: String,
    val subject: String,
    val notBeforeEpochSeconds: Long,
    val notAfterEpochSeconds: Long,
    val sha256Fingerprint: String,
    val pemUrl: String,
    val derUrl: String,
    val certPem: String,
)

data class ImportedReaderKey(
    val id: String,
    val label: String,
    val privateKey: PrivateKey,
    val certChain: X509CertChain,
    val algorithmLabel: String,
    val sourceLabel: String,
)

data class EphemeralReaderKey(
    val id: String,
    val label: String,
    val algorithm: Algorithm,
    val privateKey: PrivateKey,
    val certChain: X509CertChain,
    val autoRotate: Boolean = true,
)

data class DataElementConfig(
    val name: String,
    val intentToRetain: Boolean = false,
)

data class NamespaceConfig(
    val name: String,
    val elements: List<DataElementConfig>,
)

data class ElementRefConfig(
    val namespace: String = "org.iso.18013.5.1",
    val elementIdentifier: String = "",
)

data class AlternativeDataElementConfig(
    val requestedElement: ElementRefConfig = ElementRefConfig("org.iso.18013.5.1", "given_name"),
    val alternativeSets: List<List<ElementRefConfig>> = emptyList(),
)

data class MappingEntryConfig(
    val dataElementName: String,
    val jsonPathText: String,
)

data class OtherInfoEntryConfig(
    val key: String,
    val cdnValue: String,
)

data class TransactionDataEntryConfig(
    val id: String = newUiId("tx"),
    val typeIdentifier: String,
    val displayName: String,
    val cborHex: String,
    val cdnText: String,
)

internal fun validateTextAcceptanceTransactions(entries: List<TransactionDataEntryConfig>) {
    require(entries.count { it.typeIdentifier.trim() == TextAcceptanceTransaction.identifier } <= 1) {
        "Only one text acceptance transaction is allowed per document request"
    }
}

data class DocEncryptionConfig(
    val enabled: Boolean = false,
    val mode: String = "ephemeral", // "ephemeral" or "custom"
    val ephemeralCurve: String = EcCurve.P256.name, // P256, P384, or P521
    val ephemeralAttachSelfSignedCert: Boolean = false,
    val recipientPrivateKey: EcPrivateKey? = null,
    val customPublicKeyText: String = "",
    val customCertChainPem: String = "",
    val nonceHex: String = "",
    val matchSameDocuments: String = "",
    val otherInfo: List<OtherInfoEntryConfig> = emptyList(),
)

data class DocRequestConfig(
    val id: String = newUiId("doc"),
    val docType: String,
    val namespaces: List<NamespaceConfig> = emptyList(),
    val docFormat: String = "", // "", "mso_mdoc", "dc+sd-jwt", "mso_mdoc_zk"
    val uniqueDocSetRequired: String = "default", // "default", "true", "false"
    val maximumResponseSize: String = "",
    val nonKeyBoundSupported: String = "default", // "default", "true", "false"
    val zkEnabled: Boolean = false,
    val zkRequired: Boolean = false,
    val selectedZkCircuitIds: Set<String> = emptySet(),
    val issuerIdentifiersHex: String = "",
    val encryption: DocEncryptionConfig = DocEncryptionConfig(),
    val transactionData: List<TransactionDataEntryConfig> = emptyList(),
    val alternativeDataElements: List<AlternativeDataElementConfig> = emptyList(),
    val dataElementIdentifierMapping: List<MappingEntryConfig> = emptyList(),
    val otherInfo: List<OtherInfoEntryConfig> = emptyList(),
    val readerAuthKeyRef: String? = null,
)

data class DocumentSetConfig(
    val docRequestIds: List<Int> = listOf(0),
)

internal const val ISO_18013_PURPOSE_CONTROLLER_ID = "org.iso.jtc1.sc17"

internal val ISO_18013_STANDARD_PURPOSE_HINTS: List<Pair<Int, String>> = listOf(
    1 to "Identity Verification (1)",
    2 to "Driving Privileges (2)",
    3 to "Age Verification (3)",
)

internal fun describePurposeHint(namespace: String, code: Int): String {
    val trimmedNs = namespace.trim()
    if (trimmedNs == ISO_18013_PURPOSE_CONTROLLER_ID) {
        val label = when (code) {
            1 -> "Identity Verification"
            2 -> "Driving Privileges"
            3 -> "Age Verification"
            else -> null
        }
        if (label != null) {
            return "$label ($trimmedNs:$code)"
        }
    }
    return if (trimmedNs.isEmpty()) "code=$code" else "$trimmedNs:$code"
}

internal fun toggleIsoPurposeHint(
    hints: List<PurposeHintConfig>,
    code: Int,
): List<PurposeHintConfig> {
    val existing = hints.firstOrNull { it.namespace.trim() == ISO_18013_PURPOSE_CONTROLLER_ID }
    val withoutIso = hints.filterNot { it.namespace.trim() == ISO_18013_PURPOSE_CONTROLLER_ID }
    return if (existing != null && existing.code == code) {
        withoutIso
    } else {
        listOf(PurposeHintConfig(namespace = ISO_18013_PURPOSE_CONTROLLER_ID, code = code)) + withoutIso
    }
}

internal fun findDuplicatePurposeHintControllerIds(hints: List<PurposeHintConfig>): Set<String> {
    val seen = hashSetOf<String>()
    val duplicates = linkedSetOf<String>()
    for (hint in hints) {
        val controllerId = hint.namespace.trim()
        if (controllerId.isNotEmpty() && !seen.add(controllerId)) {
            duplicates.add(controllerId)
        }
    }
    return duplicates
}

internal fun formatPurposeHintsSummaryText(config: DeviceRequestConfig): String {
    if (config.versionMode == "1.0" || !config.deviceRequestInfoEnabled) {
        return "None"
    }
    val allHints = buildList {
        config.useCases.forEachIndexed { ucIdx, uc ->
            val ucHints = uc.purposeHints.filter { it.namespace.isNotBlank() }
            if (ucHints.isNotEmpty()) {
                val joined = ucHints.joinToString(", ") { describePurposeHint(it.namespace, it.code) }
                if (config.useCases.size > 1) {
                    add("UC#${ucIdx + 1}: $joined")
                } else {
                    add(joined)
                }
            }
        }
    }
    return if (allHints.isEmpty()) "None" else allHints.joinToString(" • ")
}

data class PurposeHintConfig(
    val namespace: String = ISO_18013_PURPOSE_CONTROLLER_ID,
    val code: Int = 1,
)

data class UseCaseConfig(
    val id: String = newUiId("uc"),
    val mandatory: Boolean = true,
    val documentSets: List<DocumentSetConfig> = listOf(DocumentSetConfig(listOf(0))),
    val purposeHints: List<PurposeHintConfig> = emptyList(),
)

data class DeviceRequestConfig(
    val title: String = "Custom ISO 18013-5 Request",
    val versionMode: String = "1.1", // "1.1" or "1.0"
    val docRequests: List<DocRequestConfig> = emptyList(),
    val deviceRequestInfoEnabled: Boolean = true,
    val useCases: List<UseCaseConfig> = emptyList(),
    val deviceRequestOtherInfo: List<OtherInfoEntryConfig> = emptyList(),
    val readerAuthAllKeyRefs: List<String> = listOf(KeyRefs.BUILTIN_P384),
    val rawDeviceRequestCdnOverride: String? = null,
)

internal fun hasMissingV11UseCases(config: DeviceRequestConfig): Boolean {
    if (config.rawDeviceRequestCdnOverride != null) return false
    if (config.docRequests.isEmpty()) return false
    if (config.versionMode == "1.0") return false
    if (!config.deviceRequestInfoEnabled || config.useCases.isEmpty()) return true
    val validIndices = config.docRequests.indices
    return config.useCases.none { uc ->
        uc.documentSets.any { ds -> ds.docRequestIds.any { it in validIndices } }
    }
}

data class BuiltDeviceRequestResult(
    val deviceRequest: DeviceRequest,
    val docEncryptionPrivateKeys: Map<Int, EcPrivateKey>,
    val previewPlaceholderUsed: Boolean,
)

data class VerifierResponseResult(
    val transport: VerifierTransport,
    val timestampEpochMs: Long,
    val title: String,
    val deviceResponse: DeviceResponse?,
    val deviceRequest: DeviceRequest?,
    val sessionTranscript: DataItem?,
    val docEncryptionKeys: Map<Int, EcPrivateKey>,
    val verificationError: String,
    val transportError: String,
    val rawRequestHex: String,
    val rawResponseHex: String,
    val rawSessionTranscriptHex: String,
    val rawEncryptionInfoHex: String,
    val rawW3cJson: String,
    val readerEngagementUri: String,
    val verificationStatus: String,
    val zkpUnverified: Boolean = false,
    val decryptedEncryptedBlocks: List<DecryptedEncryptedBlockOutcome> = emptyList(),
    val coreVerifyError: String? = null,
    val hasZkVerifyFailure: Boolean = false,
)

internal const val MAX_ISSUER_IDENTIFIER_AKIS = 32
internal const val MAX_ISSUER_IDENTIFIER_AKI_BYTES = 128

private val AKI_BASE64URL_UNPADDED_REGEX = Regex("^[A-Za-z0-9_-]+$")
private val AKI_HEX_CHARS_REGEX = Regex("^[0-9a-fA-F]+$")

/**
 * Issuer certificate Authority/Subject Key Identifier option surfaced from Trusted Issuers
 * for quick selection across both ISO 18013-5 (`issuerIdentifiers`) and OpenID4VP
 * (`trusted_authorities`).
 */
data class TrustedAuthorityOption(
    val akiHex: String,
    val akiBase64Url: String,
    val label: String,
    val docTypes: List<String> = emptyList(),
)

/**
 * Collects unique Authority/Subject Key Identifier quick-pick options from active
 * [TrustEntry] entries (standalone X.509 CA certs and verified, currently valid signed VICALs).
 */
suspend fun collectTrustedAuthorityOptions(
    activeEntries: List<TrustEntry>,
    atTime: Instant = Clock.System.now(),
): List<TrustedAuthorityOption> {
    val collected = linkedMapOf<String, TrustedAuthorityOption>()
    fun addOption(
        akiHex: String,
        akiBase64Url: String,
        label: String,
        docTypes: List<String> = emptyList(),
    ) {
        val existing = collected[akiBase64Url]
        if (existing == null) {
            collected[akiBase64Url] = TrustedAuthorityOption(
                akiHex = akiHex,
                akiBase64Url = akiBase64Url,
                label = label,
                docTypes = docTypes.distinct(),
            )
        } else {
            val mergedDocs = (existing.docTypes + docTypes).distinct()
            collected[akiBase64Url] = existing.copy(docTypes = mergedDocs)
        }
    }
    for (entry in activeEntries) {
        when (entry) {
            is TrustEntryX509Cert -> {
                val akiBytes = entry.certificate.subjectKeyIdentifier
                    ?.takeIf { it.size in 1..MAX_ISSUER_IDENTIFIER_AKI_BYTES }
                    ?: continue
                val label = entry.metadata.displayName
                    ?: entry.certificate.subject.commonName
                    ?: "Trusted Issuer X.509"
                addOption(
                    akiHex = akiBytes.toHex().lowercase(),
                    akiBase64Url = akiBytes.toBase64Url(),
                    label = label,
                )
            }
            is TrustEntryVical -> {
                try {
                    val parsed = SignedVical.parse(
                        encodedSignedVical = entry.encodedSignedVical.toByteArray(),
                        disableSignatureVerification = false,
                    )
                    val vicalNotAfter = parsed.vical.notAfter
                    if (atTime < parsed.vical.date || (vicalNotAfter != null && atTime > vicalNotAfter)) {
                        continue
                    }
                    val vicalLabel = entry.metadata.displayName ?: parsed.vical.vicalProvider
                    parsed.vical.certificateInfos.forEach { info ->
                        val akiBytes = info.ski.toByteArray()
                            .takeIf { it.size in 1..MAX_ISSUER_IDENTIFIER_AKI_BYTES }
                            ?: return@forEach
                        val issuerName = info.issuingAuthority
                            ?: info.certificate.subject.commonName
                            ?: vicalLabel
                        addOption(
                            akiHex = akiBytes.toHex().lowercase(),
                            akiBase64Url = akiBytes.toBase64Url(),
                            label = "$issuerName (VICAL)",
                            docTypes = info.docTypes,
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                }
            }
            else -> Unit
        }
    }
    return collected.values.toList()
}

/**
 * Parses an Authority/Subject Key Identifier entered in either hexadecimal (optional `0x` prefix,
 * `:` separators, or whitespace) or unpadded base64url, returning `(canonicalLowercaseHex,
 * canonicalBase64Url)`.
 *
 * @param raw user-entered AKI string.
 * @param inputFormat `"hex"` or `"base64url"`.
 * @throws IllegalArgumentException if [raw] is blank, oversized, malformed, or outside `1..128` bytes.
 */
fun parseIssuerIdentifierAki(raw: String, inputFormat: String = "hex"): Pair<String, String> {
    val trimmed = raw.trim()
    require(trimmed.isNotEmpty()) { "AKI input must not be empty" }
    require(trimmed.length <= 512) { "AKI input exceeds 512 characters" }
    val decoded = when (inputFormat) {
        "hex" -> {
            var clean = trimmed
            if (clean.startsWith("0x", ignoreCase = true)) {
                clean = clean.substring(2)
            }
            clean = clean.replace(":", "").replace(Regex("\\s+"), "")
            require(clean.isNotEmpty() && AKI_HEX_CHARS_REGEX.matches(clean) && clean.length % 2 == 0) {
                "AKI must be an even-length hexadecimal string (optional 0x prefix or ':' separators)"
            }
            clean.fromHex()
        }
        "base64url" -> {
            require(AKI_BASE64URL_UNPADDED_REGEX.matches(trimmed)) {
                "AKI must be unpadded base64url characters (A-Z, a-z, 0-9, '-', '_')"
            }
            try {
                trimmed.fromBase64Url()
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid base64url AKI: ${e.message}", e)
            }
        }
        else -> throw IllegalArgumentException("Unsupported AKI input format '$inputFormat'")
    }
    require(decoded.size in 1..MAX_ISSUER_IDENTIFIER_AKI_BYTES) {
        "Decoded AKI must be between 1 and $MAX_ISSUER_IDENTIFIER_AKI_BYTES bytes"
    }
    return decoded.toHex().lowercase() to decoded.toBase64Url()
}

/**
 * Parses a comma/whitespace/newline-separated list of hexadecimal issuer identifiers, enforcing
 * byte-size bounds and [MAX_ISSUER_IDENTIFIER_AKIS].
 *
 * @throws IllegalArgumentException if any token is malformed or exceeds bounds.
 */
fun parseIssuerIdentifiersHexList(raw: String): List<String> {
    val tokens = raw.split(Regex("[,\\s\\n]+"))
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    require(tokens.size <= MAX_ISSUER_IDENTIFIER_AKIS) {
        "issuerIdentifiers exceeds maximum of $MAX_ISSUER_IDENTIFIER_AKIS entries"
    }
    return tokens.map { parseIssuerIdentifierAki(it, "hex").first }.distinct()
}

/**
 * Non-throwing helper for UI display of `DocRequestConfig.issuerIdentifiersHex` entries.
 */
internal fun parseIssuerIdentifiersHexForDisplay(raw: String): List<String> =
    raw.split(Regex("[,\\s\\n]+"))
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .map { tok ->
            try {
                parseIssuerIdentifierAki(tok, "hex").first
            } catch (_: IllegalArgumentException) {
                tok.lowercase()
            }
        }
        .distinct()

/**
 * Collects top-level and 1-level nested JSON claim paths from [attributes].
 */
fun collectJsonClaimPaths(attributes: Collection<DocumentAttribute>): List<List<String>> = buildList {
    attributes.forEach { attr ->
        add(listOf(attr.identifier))
        attr.embeddedAttributes.forEach { child ->
            add(listOf(attr.identifier, child.identifier))
        }
    }
}

/**
 * Returns the ISO 18013-5 element identifier synthesized for an SD-JWT claim [path] in namespace `"_"`,
 * matching `deviceRequestAddQueries()`.
 */
fun sdJwtIsoElementId(path: List<String>): String =
    "sdjwtkb_" + path.joinToString("_")

fun newUiId(prefix: String): String = "$prefix-${Crypto.secureRandom.nextBytes(6).toHex()}"

fun createVerifierDocTypeRepository(): DocumentTypeRepository =
    DocumentTypeRepository().apply {
        addKnownTypes()
        addUtopiaTypes()
    }

fun getAllMultiDocumentCannedRequests(): List<MultiDocumentCannedRequest> =
    org.multipaz.utopia.knowntypes.wellKnownMultipleDocumentRequests

fun getDefaultLongfellowCircuits(): List<ZkSystemSpec> =
    LongfellowZkSystem().apply { addDefaultCircuits() }.systemSpecs

fun keyDisplayLabel(publicKey: PublicKey): String = when (publicKey) {
    is org.multipaz.crypto.EcPublicKeyDoubleCoordinate -> "EC ${publicKey.curve.name}"
    is org.multipaz.crypto.EcPublicKeyOkp -> "OKP ${publicKey.curve.name}"
    is org.multipaz.crypto.RsaPublicKey -> "RSA-${publicKey.modulus.size * 8}"
    is org.multipaz.crypto.MlDsaPublicKey -> publicKey.algorithm.name
    is org.multipaz.crypto.HybridPublicKey -> publicKey.algorithm.name
    is org.multipaz.crypto.MlKemPublicKey -> publicKey.algorithm.name
    is org.multipaz.crypto.HybridKemPublicKey -> publicKey.algorithm.name
}

/**
 * Parses one or more X.509 certificates from PEM blocks, Base64/Base64Url, or Hex DER.
 */
private const val MAX_CERT_CHAIN_INPUT_CHARS = 2 * 1024 * 1024

fun parseX509CertChainFromInput(raw: String): X509CertChain {
    val trimmed = raw.trim()
    require(trimmed.isNotEmpty()) { "Certificate input is empty" }
    require(trimmed.length <= MAX_CERT_CHAIN_INPUT_CHARS) {
        "Certificate input exceeds maximum allowed length (2 MiB)"
    }
    if (trimmed.contains("-----BEGIN")) {
        val blocks = Regex("-----BEGIN [^-]+-----[\\s\\S]*?-----END [^-]+-----")
            .findAll(trimmed)
            .map { it.value }
            .toList()
        if (blocks.isNotEmpty()) {
            return X509CertChain(blocks.map { X509Cert.fromPem(it) })
        }
        return X509CertChain(listOf(X509Cert.fromPem(trimmed)))
    }
    val bytes = decodeInputToBytes(trimmed)
    require(bytes.isNotEmpty()) { "Could not decode certificate bytes" }
    return X509CertChain(listOf(X509Cert(ByteString(bytes))))
}

fun parseX509CertChainsFromInput(raw: String): List<X509CertChain> {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return emptyList()
    val sections = mutableListOf<String>()
    val current = mutableListOf<String>()
    for (line in trimmed.lineSequence()) {
        if (line.trim() == "---") {
            val chunk = current.joinToString("\n").trim()
            if (chunk.isNotEmpty()) {
                sections += chunk
            }
            current.clear()
        } else {
            current += line
        }
    }
    val trailing = current.joinToString("\n").trim()
    if (trailing.isNotEmpty()) {
        sections += trailing
    }
    return sections.map { parseX509CertChainFromInput(it) }
}

internal fun encryptionCurveFromName(name: String): EcCurve = when (name) {
    EcCurve.P384.name, "P-384" -> EcCurve.P384
    EcCurve.P521.name, "P-521" -> EcCurve.P521
    else -> EcCurve.P256
}

/**
 * Parses a [PrivateKey] from PEM (PKCS#8 or SEC1 EC), JWK JSON, or COSE Key Hex/Base64.
 */
fun parsePrivateKeyFromInput(raw: String, matchingPublicKey: PublicKey? = null): PrivateKey {
    val trimmed = raw.trim()
    require(trimmed.isNotEmpty()) { "Private key input is empty" }
    return when {
        trimmed.startsWith("{") -> {
            validateJsonNestingDepth(trimmed)
            val jwk = Json.parseToJsonElement(trimmed).jsonObject
            PrivateKey.fromJwk(jwk)
        }
        trimmed.contains("-----BEGIN EC PRIVATE KEY-----") -> {
            throw IllegalArgumentException(
                "SEC1 EC PRIVATE KEY PEM is not supported directly; convert to PKCS#8 " +
                    "(-----BEGIN PRIVATE KEY-----), JWK, or COSE Key."
            )
        }
        trimmed.contains("-----BEGIN") -> {
            PrivateKey.fromPem(trimmed, matchingPublicKey)
        }
        else -> {
            val dataItem = try {
                Cdn.parse(trimmed)
            } catch (_: Throwable) {
                Cbor.decode(decodeInputToBytes(trimmed))
            }
            PrivateKey.fromCoseKey(CoseKey.fromDataItem(dataItem))
        }
    }
}

/**
 * Extracts all Reader Auth signing keys from a parsed [DeviceRequest] for inspection or hydration checks.
 */
fun extractReaderAuthAlgorithms(devReq: DeviceRequest): List<String> {
    val labels = mutableListOf<String>()
    devReq.readerAuthAll.forEachIndexed { idx, sig ->
        val alg = sig.protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel]?.asNumber?.toInt()
            ?.let { Algorithm.fromCoseAlgorithmIdentifier(it).name } ?: "COSE"
        labels.add("ReaderAuthAll[$idx]: $alg")
    }
    devReq.docRequests.forEachIndexed { idx, dr ->
        dr.readerAuth?.let { sig ->
            val alg = sig.protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel]?.asNumber?.toInt()
                ?.let { Algorithm.fromCoseAlgorithmIdentifier(it).name } ?: "COSE"
            labels.add("Doc[$idx]: $alg")
        }
    }
    return labels
}

/**
 * Hydrates a [DeviceRequestConfig] from a [SingleDocumentCannedRequest].
 */
fun configFromSingleCannedRequest(
    title: String,
    canned: SingleDocumentCannedRequest,
    format: String,
    defaultKeyRef: String?,
    docTypeRepo: DocumentTypeRepository? = null,
    zkSystemSpecs: List<ZkSystemSpec> = getDefaultLongfellowCircuits(),
): DeviceRequestConfig {
    val useVc = (format == "vc" || format == "dc+sd-jwt") && canned.jsonRequest != null
    val dcql = when {
        useVc -> canned.jsonRequest!!.toDcql()
        canned.mdocRequest != null -> canned.mdocRequest!!.toDcql(zkSystemSpecs)
        canned.jsonRequest != null -> canned.jsonRequest!!.toDcql()
        else -> return DeviceRequestConfig(title = title)
    }

    val transactionsMap = if (canned.transactionData.isNotEmpty()) {
        val txDataMap = linkedMapOf<String, DataItem>()
        for (cannedTx in canned.transactionData) {
            @Suppress("UNCHECKED_CAST")
            val txType = cannedTx.transactionType as TransactionType<Any>
            txDataMap[txType.iso18013RequestInfoIdentifier] = txType.serializeIso18013Request(cannedTx.payload)
        }
        mapOf("cred1" to TransactionsInfo(txDataMap))
    } else {
        emptyMap()
    }

    val converted = buildDeviceRequestFromDcql(
        sessionTranscript = Cbor.decode(byteArrayOf(0x80.toByte())),
        dcql = dcql,
        transactions = transactionsMap,
    )
    val hydrated = configFromDeviceRequest(
        devReq = converted,
        titleOverride = title,
        docTypeRepo = docTypeRepo,
        defaultKeyRef = defaultKeyRef,
    )
    return hydrated.copy(
        versionMode = "1.1",
        deviceRequestInfoEnabled = true,
        docRequests = hydrated.docRequests.map { it.copy(readerAuthKeyRef = null) },
        readerAuthAllKeyRefs = listOfNotNull(defaultKeyRef),
    )
}

/**
 * Hydrates a [DeviceRequestConfig] from a [MultiDocumentCannedRequest] via DCQL conversion.
 */
fun configFromMultiCannedRequest(
    canned: MultiDocumentCannedRequest,
    docTypeRepo: DocumentTypeRepository,
    defaultKeyRef: String?,
): DeviceRequestConfig {
    val transactionsMap = mutableMapOf<String, TransactionsInfo>()
    val rawTxJson = canned.transactionData
    if (!rawTxJson.isNullOrBlank()) {
        val txArray = Json.parseToJsonElement(rawTxJson).jsonArray
        for (txElem in txArray) {
            val txObj = txElem.jsonObject
            val typeId = txObj["type"]?.jsonPrimitive?.content ?: continue
            val txType = docTypeRepo.getTransactionTypeByIdentifier(typeId) ?: continue
            val parsedItem: DataItem = try {
                @Suppress("UNCHECKED_CAST")
                val typed = txType as TransactionType<Any>
                val payload = typed.parseOpenId4VpRequest(txObj.toString())
                typed.serializeIso18013Request(payload)
            } catch (_: Throwable) {
                continue
            }
            val credIds = txObj["credential_ids"]?.jsonArray?.mapNotNull { it.jsonPrimitive.content } ?: emptyList()
            for (credId in credIds) {
                val existing = transactionsMap[credId]?.data?.toMutableMap() ?: mutableMapOf()
                existing[txType.iso18013RequestInfoIdentifier] = parsedItem
                transactionsMap[credId] = TransactionsInfo(existing)
            }
        }
    }

    val converted = buildDeviceRequestFromDcql(
        sessionTranscript = Cbor.decode(byteArrayOf(0x80.toByte())),
        dcqlString = canned.dcqlString,
        transactions = transactionsMap,
    )
    val hydrated = configFromDeviceRequest(
        devReq = converted,
        titleOverride = canned.displayName,
        docTypeRepo = docTypeRepo,
        defaultKeyRef = defaultKeyRef,
    )
    return hydrated.copy(
        versionMode = "1.1",
        deviceRequestInfoEnabled = true,
        docRequests = hydrated.docRequests.map { it.copy(readerAuthKeyRef = null) },
        readerAuthAllKeyRefs = listOfNotNull(defaultKeyRef),
    )
}

/**
 * Hydrates an editable [DeviceRequestConfig] from any parsed CBOR [DeviceRequest].
 */
fun configFromDeviceRequest(
    devReq: DeviceRequest,
    titleOverride: String? = null,
    docTypeRepo: DocumentTypeRepository? = null,
    defaultKeyRef: String? = null,
): DeviceRequestConfig {
    val rawDevReq = devReq.toDataItem()
    val rawDocRequests = rawDevReq.getOrNull("docRequests")?.asArray
    val docRequests = devReq.docRequests.mapIndexed { idx, dr ->
        val nsConfigs = dr.nameSpaces.map { (nsName, elemMap) ->
            NamespaceConfig(
                name = nsName,
                elements = elemMap.map { (elemName, retain) -> DataElementConfig(elemName, retain) },
            )
        }
        val dri = dr.docRequestInfo
        val encConfig = dri?.docResponseEncryption?.let { enc ->
            DocEncryptionConfig(
                enabled = true,
                mode = "custom",
                ephemeralCurve = enc.recipientPublicKey.curve.name,
                recipientPrivateKey = null,
                customPublicKeyText = Cbor.encode(enc.recipientPublicKey.toCoseKey().toDataItem()).toHex(),
                customCertChainPem = enc.recipientCertificates.joinToString("\n---\n") { chain ->
                    chain.certificates.joinToString("\n") { it.toPem() }
                },
                nonceHex = enc.nonce?.toByteArray()?.toHex() ?: "",
                matchSameDocuments = enc.matchSameDocuments?.toString() ?: "",
                otherInfo = enc.otherInfo.map { (k, v) ->
                    OtherInfoEntryConfig(k, Cdn.encode(v, CdnGeneratorOptions.Default))
                },
            )
        } ?: DocEncryptionConfig()

        val txConfigs = dri?.transactionData?.data?.map { (txId, dataItem) ->
            val knownName = docTypeRepo?.transactionTypes?.find { it.iso18013RequestInfoIdentifier == txId }?.displayName
                ?: txId
            TransactionDataEntryConfig(
                typeIdentifier = txId,
                displayName = knownName,
                cborHex = Cbor.encode(dataItem).toHex(),
                cdnText = Cdn.encode(dataItem, CdnGeneratorOptions.Pretty),
            )
        } ?: emptyList()

        val alts = dri?.alternativeDataElements?.map { alt ->
            AlternativeDataElementConfig(
                requestedElement = ElementRefConfig(alt.requestedElement.namespace, alt.requestedElement.dataElement),
                alternativeSets = alt.alternativeElementSets.map { list ->
                    list.map { ref -> ElementRefConfig(ref.namespace, ref.dataElement) }
                },
            )
        } ?: emptyList()

        val mappings = dri?.dataElementIdentifierMapping?.map { (elemName, jsonArr) ->
            MappingEntryConfig(elemName, jsonArr.toString())
        } ?: emptyList()

        val otherInfoList = dri?.otherInfo?.map { (k, v) ->
            OtherInfoEntryConfig(k, Cdn.encode(v, CdnGeneratorOptions.Default))
        } ?: emptyList()

        val hasDocSig = try {
            rawDocRequests?.getOrNull(idx)?.getOrNull("readerAuth") != null
        } catch (_: Throwable) {
            false
        }

        DocRequestConfig(
            docType = dr.docType,
            namespaces = nsConfigs,
            docFormat = dri?.docFormat ?: "",
            uniqueDocSetRequired = when (dri?.uniqueDocSetRequired) {
                true -> "true"
                false -> "false"
                null -> "default"
            },
            maximumResponseSize = dri?.maximumResponseSize?.toString() ?: "",
            nonKeyBoundSupported = when (dri?.nonKeyBoundSupported) {
                true -> "true"
                false -> "false"
                null -> "default"
            },
            zkEnabled = dri?.zkRequest != null,
            zkRequired = dri?.zkRequest?.zkRequired ?: false,
            selectedZkCircuitIds = dri?.zkRequest?.systemSpecs?.map { it.id }?.toSet() ?: emptySet(),
            issuerIdentifiersHex = dri?.issuerIdentifiers?.let { ids ->
                require(ids.size <= MAX_ISSUER_IDENTIFIER_AKIS) {
                    "issuerIdentifiers exceeds maximum of $MAX_ISSUER_IDENTIFIER_AKIS entries"
                }
                ids.map { bs ->
                    require(bs.size in 1..MAX_ISSUER_IDENTIFIER_AKI_BYTES) {
                        "Decoded AKI must be between 1 and $MAX_ISSUER_IDENTIFIER_AKI_BYTES bytes"
                    }
                    bs.toByteArray().toHex().lowercase()
                }.distinct().joinToString("\n")
            } ?: "",
            encryption = encConfig,
            transactionData = txConfigs,
            alternativeDataElements = alts,
            dataElementIdentifierMapping = mappings,
            otherInfo = otherInfoList,
            readerAuthKeyRef = if (hasDocSig) defaultKeyRef else null,
        )
    }

    val hasReaderAuthAll = try {
        rawDevReq.getOrNull("readerAuthAll")?.asArray?.isNotEmpty() == true
    } catch (_: Throwable) {
        false
    }
    val useCases = devReq.deviceRequestInfo?.useCases?.map { uc ->
        UseCaseConfig(
            mandatory = uc.mandatory,
            documentSets = uc.documentSets.map { ds -> DocumentSetConfig(ds.docRequestIds) },
            purposeHints = uc.purposeHints.map { (ns, code) -> PurposeHintConfig(ns, code) },
        )
    } ?: listOf(
        UseCaseConfig(
            mandatory = true,
            documentSets = listOf(DocumentSetConfig(docRequests.indices.toList().ifEmpty { listOf(0) })),
        )
    )

    val devReqOtherInfo = devReq.deviceRequestInfo?.dataItem?.asMap?.entries?.mapNotNull { (k, v) ->
        if (k is Tstr && k.asTstr != "useCases") {
            OtherInfoEntryConfig(k.asTstr, Cdn.encode(v, CdnGeneratorOptions.Default))
        } else {
            null
        }
    }.orEmpty()

    val title = titleOverride ?: docRequests.joinToString(" + ") { it.docType }
    return DeviceRequestConfig(
        title = title.ifBlank { "Imported DeviceRequest" },
        versionMode = if (devReq.version == "1.0") "1.0" else "1.1",
        docRequests = docRequests,
        deviceRequestInfoEnabled = devReq.deviceRequestInfo != null,
        useCases = useCases,
        deviceRequestOtherInfo = devReqOtherInfo,
        readerAuthAllKeyRefs = if (hasReaderAuthAll && defaultKeyRef != null) listOf(defaultKeyRef) else emptyList(),
    )
}

/**
 * Decodes an arbitrary user-pasted [DeviceRequest] (Hex, Base64, Base64Url, CDN, or W3C DC API JSON).
 */
fun parseEncodedDeviceRequestInput(input: String): DeviceRequest {
    val trimmed = input.trim()
    require(trimmed.isNotEmpty()) { "Input is empty" }
    require(trimmed.length <= MAX_DEVICE_REQUEST_INPUT_CHARS) {
        "DeviceRequest input exceeds maximum allowed size (${MAX_DEVICE_REQUEST_INPUT_CHARS} chars)"
    }
    val bytes: ByteArray = if (trimmed.startsWith("{")) {
        validateJsonNestingDepth(trimmed)
        val obj = Json.parseToJsonElement(trimmed).jsonObject
        val b64Url = when {
            obj.containsKey("digital") -> obj["digital"]!!.jsonObject["requests"]!!
                .jsonArray[0].jsonObject["data"]!!.jsonObject["deviceRequest"]!!.jsonPrimitive.content
            obj.containsKey("requests") -> obj["requests"]!!
                .jsonArray[0].jsonObject["data"]!!.jsonObject["deviceRequest"]!!.jsonPrimitive.content
            obj.containsKey("deviceRequest") -> obj["deviceRequest"]!!.jsonPrimitive.content
            else -> throw IllegalArgumentException("JSON must contain 'deviceRequest'")
        }
        b64Url.fromBase64Url()
    } else {
        decodeInputToBytes(trimmed)
    }
    require(bytes.isNotEmpty()) { "Decoded DeviceRequest payload is empty" }
    return DeviceRequest.fromDataItem(Cbor.decode(bytes))
}

/**
 * Strips `readerAuth` / `readerAuthAll` COSE signatures from a decoded `DeviceRequest` CBOR map
 * before seeding the editable Raw DeviceRequest CDN textarea.
 */
fun stripReaderAuthFromDeviceRequestDataItem(devReqItem: DataItem): DataItem {
    if (devReqItem !is CborMap) return devReqItem
    return buildCborMap {
        for ((k, v) in devReqItem.asMap) {
            if (k is Tstr && k.asTstr == "readerAuthAll") continue
            if (k is Tstr && k.asTstr == "docRequests" && v is CborArray) {
                putCborArray("docRequests") {
                    for (entry in v.items) {
                        if (entry is CborMap) {
                            add(
                                buildCborMap {
                                    for ((dk, dv) in entry.asMap) {
                                        if (dk is Tstr && dk.asTstr == "readerAuth") continue
                                        put(dk, dv)
                                    }
                                }
                            )
                        } else {
                            add(entry)
                        }
                    }
                }
            } else {
                put(k, v)
            }
        }
    }
}

/**
 * Parses and validates raw CBOR Diagnostic Notation (CDN) into a `DeviceRequest` map + model.
 */
fun parseRawDeviceRequestCdn(rawCdn: String): Pair<CborMap, DeviceRequest> {
    val trimmed = rawCdn.trim()
    require(trimmed.isNotEmpty()) { "Raw DeviceRequest CDN is empty" }
    require(trimmed.length <= MAX_DEVICE_REQUEST_INPUT_CHARS) {
        "Raw DeviceRequest CDN exceeds maximum allowed size ($MAX_DEVICE_REQUEST_INPUT_CHARS chars)"
    }
    val parsed = Cdn.parse(trimmed)
    require(parsed is CborMap) { "Raw DeviceRequest CDN must be a CBOR map" }
    val devReq = DeviceRequest.fromDataItem(parsed)
    require(devReq.docRequests.isNotEmpty()) { "Raw DeviceRequest must contain at least one docRequest" }
    return parsed to devReq
}

/**
 * Validates raw DeviceRequest CDN synchronously against live `readerAuthAll` signing selection.
 *
 * @return Pair `(hasExplicitReaderAuthAll, errorMessage)` where `errorMessage` is empty when valid.
 */
fun validateRawDeviceRequestCdn(
    rawCdn: String,
    readerAuthAllKeyRefs: List<String>,
): Pair<Boolean, String> = try {
    val (parsedMap, devReq) = parseRawDeviceRequestCdn(rawCdn)
    val hasExplicit = parsedMap.hasKey("readerAuthAll")
    if (!hasExplicit && readerAuthAllKeyRefs.isNotEmpty() && devReq.version.mdocVersionCompareTo("1.1") < 0) {
        false to "DeviceRequest version '${devReq.version}' cannot be signed with readerAuthAll; " +
            "click Clear in Reader Authentication above or use version 1.1."
    } else {
        hasExplicit to ""
    }
} catch (e: CancellationException) {
    throw e
} catch (e: Error) {
    throw e
} catch (e: Throwable) {
    false to (e.message ?: "Invalid DeviceRequest CDN")
}

/**
 * Synchronously builds a clean unsigned `DeviceRequest` CDN seed when switching from visual mode
 * before an async preview has finished or while visual config is incomplete.
 */
suspend fun buildUnsignedDeviceRequestFallbackCdn(
    config: DeviceRequestConfig,
    allZkSpecs: List<ZkSystemSpec>,
): String {
    config.docRequests.forEach { validateTextAcceptanceTransactions(it.transactionData) }
    val tempKeysToClose = mutableListOf<EcPrivateKey>()
    return try {
        require(config.docRequests.isNotEmpty())
        val devReqInfo = buildDeviceRequestInfoFromConfig(config)
        val explicitVersion = when (config.versionMode) {
            "1.0" -> "1.0"
            "1.1" -> "1.1"
            else -> null
        }
        val builder = DeviceRequest.Builder(
            sessionTranscript = Simple.NULL,
            deviceRequestInfo = devReqInfo,
            version = explicitVersion,
        )
        config.docRequests.forEachIndexed { docIdx, docReq ->
            require(docReq.docType.isNotBlank()) { "DocRequest #$docIdx requires a DocType / VCT" }
            val nsMap = collectDocRequestNamespaces(docIdx, docReq)
            val docEnc = if (docReq.encryption.enabled) {
                val (params, createdKey) = resolveDocEncryption(docReq.encryption)
                if (createdKey != null) {
                    tempKeysToClose += createdKey
                }
                params
            } else {
                null
            }
            val docReqInfo = buildDocRequestInfoFromConfig(docIdx, docReq, allZkSpecs, docEnc)
            builder.addDocRequest(
                docType = docReq.docType.trim(),
                nameSpaces = nsMap,
                docRequestInfo = docReqInfo,
            )
        }
        Cdn.encode(builder.build().toDataItem(), CdnGeneratorOptions.Pretty)
    } catch (_: Throwable) {
        val minimalBuilder = DeviceRequest.Builder(
            sessionTranscript = Simple.NULL,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0))),
                        purposeHints = emptyMap(),
                    )
                )
            ),
            version = "1.1",
        )
        minimalBuilder.addDocRequest(
            docType = "org.iso.18013.5.1.mDL",
            nameSpaces = mapOf("org.iso.18013.5.1" to mapOf("given_name" to false)),
        )
        Cdn.encode(minimalBuilder.build().toDataItem(), CdnGeneratorOptions.Pretty)
    } finally {
        tempKeysToClose.forEach { key ->
            try {
                key.close()
            } catch (_: Throwable) {
            }
        }
    }
}

internal fun buildDeviceRequestInfoFromConfig(config: DeviceRequestConfig): DeviceRequestInfo? {
    val anyDocUsesSecondEdition = config.docRequests.any { dr ->
        dr.alternativeDataElements.isNotEmpty() ||
            dr.issuerIdentifiersHex.isNotBlank() ||
            dr.uniqueDocSetRequired != "default" ||
            dr.maximumResponseSize.isNotBlank() ||
            dr.nonKeyBoundSupported != "default" ||
            dr.zkEnabled ||
            dr.encryption.enabled ||
            dr.docFormat.isNotBlank() ||
            dr.dataElementIdentifierMapping.isNotEmpty() ||
            dr.transactionData.isNotEmpty() ||
            dr.otherInfo.isNotEmpty()
    }
    val usesReaderAuthAll = config.readerAuthAllKeyRefs.isNotEmpty()
    val effectiveDeviceRequestInfoNeeded =
        config.versionMode == "1.1" ||
            config.deviceRequestInfoEnabled ||
            usesReaderAuthAll ||
            anyDocUsesSecondEdition

    if (config.versionMode == "1.0" && (usesReaderAuthAll || anyDocUsesSecondEdition || config.deviceRequestInfoEnabled)) {
        throw IllegalArgumentException(
            "DeviceRequest version 1.0 cannot include ReaderAuthAll, DeviceRequestInfo, or ISO 18013-5 2nd Edition DocRequestInfo features"
        )
    }
    if (!effectiveDeviceRequestInfoNeeded) return null

    val useCases = if (config.deviceRequestInfoEnabled && config.useCases.isNotEmpty()) {
        config.useCases.mapIndexed { ucIdx, uc ->
            val validDocSets = uc.documentSets.map { ds ->
                val ids = ds.docRequestIds.filter { it in config.docRequests.indices }
                DocumentSet(ids.ifEmpty { listOf(0) })
            }.ifEmpty { listOf(DocumentSet(config.docRequests.indices.toList())) }
            val purposeHintsMap = linkedMapOf<String, Int>()
            for (hint in uc.purposeHints) {
                val controllerId = hint.namespace.trim()
                if (controllerId.isEmpty()) continue
                require(!purposeHintsMap.containsKey(controllerId)) {
                    "Duplicate purposeHints controllerId '$controllerId' in UseCase #${ucIdx + 1}"
                }
                purposeHintsMap[controllerId] = hint.code
            }
            UseCase(
                mandatory = uc.mandatory,
                documentSets = validDocSets,
                purposeHints = purposeHintsMap,
            )
        }
    } else {
        listOf(
            UseCase(
                mandatory = true,
                documentSets = listOf(DocumentSet(config.docRequests.indices.toList())),
                purposeHints = emptyMap(),
            )
        )
    }
    val otherInfoMap = linkedMapOf<String, DataItem>()
    for (entry in config.deviceRequestOtherInfo) {
        val key = entry.key.trim()
        val rawVal = entry.cdnValue.trim()
        if (key.isEmpty() && rawVal.isEmpty()) continue
        require(key.isNotEmpty()) { "DeviceRequestInfo.otherInfo entries require a non-blank key" }
        require(key != "useCases") {
            "DeviceRequestInfo.otherInfo cannot use reserved key 'useCases'; configure UseCases above instead"
        }
        require(rawVal.isNotEmpty()) { "DeviceRequestInfo.otherInfo entry '$key' requires a CDN value" }
        otherInfoMap[key] = Cdn.parse(rawVal)
    }
    return DeviceRequestInfo.fromValues(useCases = useCases, otherInfo = otherInfoMap)
}

private fun collectDocRequestNamespaces(
    docIdx: Int,
    docReq: DocRequestConfig,
): Map<String, Map<String, Boolean>> {
    val nsMap = linkedMapOf<String, Map<String, Boolean>>()
    for (ns in docReq.namespaces) {
        if (ns.name.isBlank()) continue
        val elemMap = linkedMapOf<String, Boolean>()
        for (el in ns.elements) {
            if (el.name.isNotBlank()) {
                elemMap[el.name.trim()] = el.intentToRetain
            }
        }
        if (elemMap.isNotEmpty()) {
            nsMap[ns.name.trim()] = elemMap
        }
    }
    require(nsMap.isNotEmpty()) { "DocRequest #$docIdx (${docReq.docType}) has no data elements" }
    return nsMap
}

private fun buildDocRequestInfoFromConfig(
    docIdx: Int,
    docReq: DocRequestConfig,
    allZkSpecs: List<ZkSystemSpec>,
    docEncryption: EncryptionParameters?,
): DocRequestInfo? {
    val issuerIds = parseIssuerIdentifiersHexList(docReq.issuerIdentifiersHex)
        .map { hex -> ByteString(hex.fromHex()) }

    val uniqueDoc = when (docReq.uniqueDocSetRequired) {
        "true" -> true
        "false" -> false
        else -> null
    }
    val nonKeyBound = when (docReq.nonKeyBoundSupported) {
        "true" -> true
        "false" -> false
        else -> null
    }
    val maxRespSize = docReq.maximumResponseSize.trim().takeIf { it.isNotEmpty() }?.let {
        it.toLongOrNull() ?: throw IllegalArgumentException("Invalid maximumResponseSize '$it'")
    }

    val zkReq = if (docReq.zkEnabled) {
        val specs = if (docReq.selectedZkCircuitIds.isEmpty()) {
            allZkSpecs
        } else {
            allZkSpecs.filter { it.id in docReq.selectedZkCircuitIds }
        }
        require(specs.isNotEmpty()) { "Select at least one ZKP circuit for DocRequest #$docIdx" }
        ZkRequest(systemSpecs = specs, zkRequired = docReq.zkRequired)
    } else {
        null
    }

    val txInfo = if (docReq.transactionData.isNotEmpty()) {
        validateTextAcceptanceTransactions(docReq.transactionData)
        val txMap = linkedMapOf<String, DataItem>()
        for (tx in docReq.transactionData) {
            if (tx.typeIdentifier.isBlank()) continue
            require(tx.cdnText.isNotBlank()) {
                "Transaction data '${tx.typeIdentifier}' has empty CDN definition"
            }
            val dataItem = Cdn.parse(tx.cdnText.trim())
            txMap[tx.typeIdentifier.trim()] = dataItem
        }
        if (txMap.isNotEmpty()) TransactionsInfo(txMap) else null
    } else {
        null
    }

    val alternatives = docReq.alternativeDataElements.mapNotNull { alt ->
        val reqNs = alt.requestedElement.namespace.trim()
        val reqId = alt.requestedElement.elementIdentifier.trim()
        if (reqNs.isEmpty() || reqId.isEmpty()) return@mapNotNull null
        val sets = alt.alternativeSets.mapNotNull { set ->
            val refs = set.filter { it.namespace.isNotBlank() && it.elementIdentifier.isNotBlank() }
                .map { ElementReference(it.namespace.trim(), it.elementIdentifier.trim()) }
            refs.takeIf { it.isNotEmpty() }
        }
        sets.takeIf { it.isNotEmpty() }?.let {
            AlternativeDataElementSet(ElementReference(reqNs, reqId), it)
        }
    }

    val mappings = linkedMapOf<String, JsonArray>()
    for (m in docReq.dataElementIdentifierMapping) {
        if (m.dataElementName.isNotBlank() && m.jsonPathText.isNotBlank()) {
            val trimmedPath = m.jsonPathText.trim()
            validateJsonNestingDepth(trimmedPath)
            mappings[m.dataElementName.trim()] = Json.parseToJsonElement(trimmedPath).jsonArray
        }
    }

    val docOtherInfo = linkedMapOf<String, DataItem>()
    for (entry in docReq.otherInfo) {
        if (entry.key.isNotBlank() && entry.cdnValue.isNotBlank()) {
            docOtherInfo[entry.key.trim()] = Cdn.parse(entry.cdnValue.trim())
        }
    }

    val hasAnyDocRequestInfo =
        alternatives.isNotEmpty() ||
            issuerIds.isNotEmpty() ||
            uniqueDoc != null ||
            maxRespSize != null ||
            zkReq != null ||
            docEncryption != null ||
            docReq.docFormat.isNotBlank() ||
            mappings.isNotEmpty() ||
            txInfo != null ||
            nonKeyBound != null ||
            docOtherInfo.isNotEmpty()

    return if (hasAnyDocRequestInfo) {
        DocRequestInfo(
            alternativeDataElements = alternatives,
            issuerIdentifiers = issuerIds,
            uniqueDocSetRequired = uniqueDoc,
            maximumResponseSize = maxRespSize,
            zkRequest = zkReq,
            docResponseEncryption = docEncryption,
            docFormat = docReq.docFormat.trim().takeIf { it.isNotEmpty() },
            dataElementIdentifierMapping = mappings,
            transactionData = txInfo,
            nonKeyBoundSupported = nonKeyBound,
            otherInfo = docOtherInfo,
        )
    } else {
        null
    }
}

private suspend fun buildSignedDeviceRequestFromRawCdn(
    rawCdn: String,
    config: DeviceRequestConfig,
    sessionTranscript: DataItem,
    resolveSigningKey: suspend (keyRef: String) -> Pair<AsymmetricKey.X509Compatible, Boolean>,
): BuiltDeviceRequestResult {
    val (parsedMap, parsedDevReq) = parseRawDeviceRequestCdn(rawCdn)
    var previewPlaceholderUsed = false
    val docEncryptionPrivateKeys = mutableMapOf<Int, EcPrivateKey>()
    var succeeded = false
    try {
        parsedDevReq.docRequests.forEachIndexed { idx, parsedDr ->
            val encParams = parsedDr.docRequestInfo?.docResponseEncryption
            val priorPrivKey = config.docRequests.getOrNull(idx)?.encryption?.recipientPrivateKey
            if (encParams != null && priorPrivKey != null && priorPrivKey.publicKey == encParams.recipientPublicKey) {
                docEncryptionPrivateKeys[idx] = priorPrivKey.duplicate()
            }
        }

        val hasExplicitReaderAuthAll = parsedMap.hasKey("readerAuthAll")
        val finalDevReq = if (!hasExplicitReaderAuthAll && config.readerAuthAllKeyRefs.isNotEmpty()) {
            require(parsedDevReq.version.mdocVersionCompareTo("1.1") >= 0) {
                "DeviceRequest version '${parsedDevReq.version}' cannot be signed with readerAuthAll; " +
                    "click Clear in Reader Authentication above or use version 1.1."
            }
            val readerAuthenticationAll = buildCborArray {
                add("ReaderAuthenticationAll")
                add(sessionTranscript)
                addCborArray {
                    parsedMap["docRequests"].asArray.forEach { docReqItem ->
                        add(docReqItem["itemsRequest"])
                    }
                }
                parsedDevReq.deviceRequestInfo?.let {
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(it.dataItem))))
                } ?: add(Simple.NULL)
            }
            val readerAuthenticationAllBytes = Cbor.encode(
                Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(readerAuthenticationAll)))
            )
            val signatures = config.readerAuthAllKeyRefs.map { keyRef ->
                val (signingKey, isPlaceholder) = resolveSigningKey(keyRef)
                if (isPlaceholder) previewPlaceholderUsed = true
                val signatureAlgorithm = signingKey.algorithm.curve?.defaultSigningAlgorithm ?: signingKey.algorithm
                val protectedHeaders = mutableMapOf<CoseLabel, DataItem>(
                    Cose.COSE_LABEL_ALG.toCoseLabel to signatureAlgorithm.coseAlgorithmIdentifier!!.toDataItem()
                )
                val unprotectedHeaders = mutableMapOf<CoseLabel, DataItem>()
                signingKey.certChain?.let { certChain ->
                    protectedHeaders[Cose.COSE_LABEL_X5T.toCoseLabel] = certChain.toCoseX5t()
                    unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel] = certChain.toCoseX5Chain(excludeRoot = true)
                }
                Cose.coseSign1Sign(
                    signingKey = signingKey,
                    message = readerAuthenticationAllBytes,
                    includeMessageInPayload = false,
                    protectedHeaders = protectedHeaders,
                    unprotectedHeaders = unprotectedHeaders,
                )
            }
            val signedMap = buildCborMap {
                for ((k, v) in parsedMap.asMap) {
                    if (k is Tstr && k.asTstr == "readerAuthAll") continue
                    put(k, v)
                }
                putCborArray("readerAuthAll") {
                    signatures.forEach { add(it.toDataItem()) }
                }
            }
            DeviceRequest.fromDataItem(signedMap)
        } else {
            parsedDevReq
        }
        succeeded = true
        return BuiltDeviceRequestResult(
            deviceRequest = finalDevReq,
            docEncryptionPrivateKeys = docEncryptionPrivateKeys,
            previewPlaceholderUsed = previewPlaceholderUsed,
        )
    } finally {
        if (!succeeded) {
            docEncryptionPrivateKeys.values.forEach { key ->
                try {
                    key.close()
                } catch (_: Throwable) {
                }
            }
        }
    }
}

private const val MAX_DEVICE_REQUEST_INPUT_CHARS = 512 * 1024
private const val MAX_JSON_NESTING_DEPTH = 32

internal fun validateJsonNestingDepth(raw: String, maxDepth: Int = MAX_JSON_NESTING_DEPTH) {
    var depth = 0
    var inString = false
    var escaped = false
    for (ch in raw) {
        if (escaped) {
            escaped = false
            continue
        }
        if (inString) {
            when (ch) {
                '\\' -> escaped = true
                '"' -> inString = false
            }
            continue
        }
        when (ch) {
            '"' -> inString = true
            '{', '[' -> {
                depth++
                require(depth <= maxDepth) {
                    "JSON nesting depth exceeds maximum allowed ($maxDepth)"
                }
            }
            '}', ']' -> {
                if (depth > 0) depth--
            }
        }
    }
}

private val JWK_PRIVATE_KEY_FIELDS = setOf("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv")
private val COSE_RSA_PRIVATE_KEY_PARAMS = listOf(
    Cose.COSE_KEY_PARAM_D_RSA,
    Cose.COSE_KEY_PARAM_P,
    Cose.COSE_KEY_PARAM_Q,
    Cose.COSE_KEY_PARAM_DP,
    Cose.COSE_KEY_PARAM_DQ,
    Cose.COSE_KEY_PARAM_QINV,
)

internal fun containsPrivateKeyMaterial(rawText: String): Boolean {
    val trimmed = rawText.trim()
    if (trimmed.isEmpty()) return false
    if (trimmed.contains("PRIVATE KEY", ignoreCase = true)) return true
    if (trimmed.length > MAX_DEVICE_REQUEST_INPUT_CHARS) return true
    if (trimmed.startsWith("{")) {
        try {
            validateJsonNestingDepth(trimmed)
            val obj = Json.parseToJsonElement(trimmed).jsonObject
            return obj.keys.any { it in JWK_PRIVATE_KEY_FIELDS }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            // Fall through to CBOR/CDN inspection since COSE CDN maps also begin with '{'.
        }
    }
    return try {
        val di = try {
            Cdn.parse(trimmed)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            Cbor.decode(decodeInputToBytes(trimmed))
        }
        val map = di.asMap
        val kty = map[CoseNumberLabel(Cose.COSE_KEY_KTY).toDataItem()]?.asNumber
        when (kty) {
            Cose.COSE_KEY_TYPE_RSA -> COSE_RSA_PRIVATE_KEY_PARAMS.any {
                map.containsKey(CoseNumberLabel(it).toDataItem())
            }
            Cose.COSE_KEY_TYPE_AKP -> map.containsKey(
                CoseNumberLabel(Cose.COSE_KEY_PARAM_PRIV_KEY).toDataItem()
            )
            4L -> map.containsKey(CoseNumberLabel(-1L).toDataItem())
            else -> map.containsKey(CoseNumberLabel(Cose.COSE_KEY_PARAM_D).toDataItem())
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
        false
    }
}

private val RESERVED_ENCRYPTION_PARAMETER_KEYS = setOf(
    "recipientPublicKey",
    "nonce",
    "recipientCertificates",
    "matchSameDocuments",
)

private suspend fun buildSelfSignedRecipientCertChain(recipientPrivKey: EcPrivateKey): X509CertChain {
    val signingAlgorithm = when (recipientPrivKey.curve) {
        EcCurve.P256 -> Algorithm.ESP256
        EcCurve.P384 -> Algorithm.ESP384
        EcCurve.P521 -> Algorithm.ESP512
        else -> throw IllegalArgumentException(
            "Unsupported docResponseEncryption ephemeral curve: ${recipientPrivKey.curve}"
        )
    }
    val now = Clock.System.now()
    val subject = X500Name.fromName("CN=Ephemeral mdoc Response Recipient, O=Multipaz Tools Verifier")
    val cert = X509Cert.Builder(
        publicKey = recipientPrivKey.publicKey,
        signingKey = AsymmetricKey.anonymous(recipientPrivKey, signingAlgorithm),
        serialNumber = ASN1Integer.fromRandom(128),
        subject = subject,
        issuer = subject,
        validFrom = now - 5.minutes,
        validUntil = now + 1.days,
    )
        .includeSubjectKeyIdentifier(true)
        .includeAuthorityKeyIdentifierAsSubjectKeyIdentifier(true)
        .setKeyUsage(setOf(X509KeyUsage.KEY_AGREEMENT))
        .build()
    return X509CertChain(listOf(cert))
}

/**
 * Resolves a [DocEncryptionConfig] into ISO 18013-5 [EncryptionParameters] and optional private key.
 */
suspend fun resolveDocEncryption(enc: DocEncryptionConfig): Pair<EncryptionParameters, EcPrivateKey?> {
    val nonceBytes = enc.nonceHex.trim().takeIf { it.isNotEmpty() }?.let { hexStr ->
        ByteString(hexStr.fromHex()).also { bytes ->
            require(bytes.size >= 16) {
                "Response encryption nonce must be at least 16 bytes (${bytes.size} given)"
            }
        }
    }
    val matchSameDocs = enc.matchSameDocuments.trim().takeIf { it.isNotEmpty() }?.let { rawIdx ->
        rawIdx.toIntOrNull()?.takeIf { it >= 0 }
            ?: throw IllegalArgumentException("Invalid matchSameDocuments DocRequest index '$rawIdx'")
    }
    val otherInfoMap = linkedMapOf<String, DataItem>()
    for (entry in enc.otherInfo) {
        val key = entry.key.trim()
        val rawVal = entry.cdnValue.trim()
        if (key.isEmpty() && rawVal.isEmpty()) continue
        require(key.isNotEmpty()) { "EncryptionParameters.otherInfo entries require a non-blank key" }
        require(key !in RESERVED_ENCRYPTION_PARAMETER_KEYS) {
            "EncryptionParameters.otherInfo cannot override reserved key '$key'"
        }
        require(rawVal.isNotEmpty()) { "EncryptionParameters.otherInfo entry '$key' requires a CDN value" }
        otherInfoMap[key] = Cdn.parse(rawVal)
    }
    val supportedCurves = setOf(EcCurve.P256, EcCurve.P384, EcCurve.P521)
    return if (enc.mode == "custom" && enc.customPublicKeyText.isNotBlank()) {
        val pubText = enc.customPublicKeyText.trim()
        require(!containsPrivateKeyMaterial(pubText)) {
            "Private key fields detected in Custom Recipient Public Key; paste ONLY a public key."
        }
        val pubKey = when {
            pubText.startsWith("{") -> EcPublicKey.fromJwk(Json.parseToJsonElement(pubText).jsonObject)
            pubText.contains("-----BEGIN") -> PublicKey.fromPem(pubText) as? EcPublicKey
                ?: throw IllegalArgumentException("Custom docResponseEncryption public key must be EC P-256, P-384, or P-521")
            else -> {
                val di = try {
                    Cdn.parse(pubText)
                } catch (_: Throwable) {
                    Cbor.decode(decodeInputToBytes(pubText))
                }
                CoseKey.fromDataItem(di).ecPublicKey
            }
        }
        require(pubKey.curve in supportedCurves) {
            "Custom docResponseEncryption public key must use EC P-256, P-384, or P-521 (got ${pubKey.curve.name})"
        }
        val certChains = if (enc.customCertChainPem.isNotBlank()) {
            require(!containsPrivateKeyMaterial(enc.customCertChainPem)) {
                "Private key fields detected in Custom Recipient Certificate Chain; paste ONLY certificates."
            }
            val chains = parseX509CertChainsFromInput(enc.customCertChainPem)
            val now = Clock.System.now()
            for ((idx, chain) in chains.withIndex()) {
                chain.validate(validateAt = now)
                require(chain.certificates.firstOrNull()?.publicKey == pubKey) {
                    "Custom encryption recipient leaf certificate at chain #$idx does not match the recipient public key"
                }
            }
            chains
        } else {
            emptyList()
        }
        EncryptionParameters.fromValues(
            recipientPublicKey = pubKey,
            recipientCertificates = certChains,
            nonce = nonceBytes,
            matchSameDocuments = matchSameDocs,
            otherInfo = otherInfoMap,
        ) to null
    } else {
        val targetCurve = encryptionCurveFromName(enc.ephemeralCurve)
        val privKey = enc.recipientPrivateKey
            ?.takeIf { it.curve == targetCurve }
            ?.duplicate()
            ?: Crypto.createEcPrivateKey(targetCurve)
        val ephemeralCerts = if (enc.ephemeralAttachSelfSignedCert) {
            listOf(buildSelfSignedRecipientCertChain(privKey))
        } else {
            emptyList()
        }
        EncryptionParameters.fromValues(
            recipientPublicKey = privKey.publicKey,
            recipientCertificates = ephemeralCerts,
            nonce = nonceBytes,
            matchSameDocuments = matchSameDocs,
            otherInfo = otherInfoMap,
        ) to privKey
    }
}

/**
 * Builds and signs a [DeviceRequest] from [config] using the supplied [resolveSigningKey] callback.
 */
suspend fun buildSignedDeviceRequest(
    config: DeviceRequestConfig,
    sessionTranscript: DataItem,
    allZkSpecs: List<ZkSystemSpec>,
    resolveSigningKey: suspend (keyRef: String) -> Pair<AsymmetricKey.X509Compatible, Boolean>,
): BuiltDeviceRequestResult {
    config.rawDeviceRequestCdnOverride?.let { rawCdn ->
        return buildSignedDeviceRequestFromRawCdn(
            rawCdn = rawCdn,
            config = config,
            sessionTranscript = sessionTranscript,
            resolveSigningKey = resolveSigningKey,
        )
    }
    require(config.docRequests.isNotEmpty()) { "At least one DocRequest must be configured" }

    var previewPlaceholderUsed = false
    val docEncryptionPrivateKeys = mutableMapOf<Int, EcPrivateKey>()
    var succeeded = false
    try {
        val usesReaderAuthAll = config.readerAuthAllKeyRefs.isNotEmpty()
        val devReqInfo = buildDeviceRequestInfoFromConfig(config)

        val explicitVersion = when (config.versionMode) {
            "1.0" -> "1.0"
            "1.1" -> "1.1"
            else -> null
        }

        val builder = DeviceRequest.Builder(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = devReqInfo,
            version = explicitVersion,
        )

        config.docRequests.forEachIndexed { docIdx, docReq ->
            require(docReq.docType.isNotBlank()) { "DocRequest #$docIdx requires a DocType / VCT" }
            val nsMap = collectDocRequestNamespaces(docIdx, docReq)
            val docEncryption = if (docReq.encryption.enabled) {
                val (params, privKey) = resolveDocEncryption(docReq.encryption)
                if (privKey != null) {
                    docEncryptionPrivateKeys[docIdx] = privKey
                }
                params
            } else {
                null
            }
            val docReqInfo = buildDocRequestInfoFromConfig(docIdx, docReq, allZkSpecs, docEncryption)

            if (docReq.readerAuthKeyRef != null) {
                val (signingKey, isPlaceholder) = resolveSigningKey(docReq.readerAuthKeyRef)
                if (isPlaceholder) previewPlaceholderUsed = true
                builder.addDocRequest(
                    docType = docReq.docType.trim(),
                    nameSpaces = nsMap,
                    docRequestInfo = docReqInfo,
                    readerKey = signingKey,
                )
            } else {
                builder.addDocRequest(
                    docType = docReq.docType.trim(),
                    nameSpaces = nsMap,
                    docRequestInfo = docReqInfo,
                )
            }
        }

        if (usesReaderAuthAll) {
            for (keyRef in config.readerAuthAllKeyRefs) {
                val (signingKey, isPlaceholder) = resolveSigningKey(keyRef)
                if (isPlaceholder) previewPlaceholderUsed = true
                builder.addReaderAuthAll(signingKey)
            }
        }

        val built = builder.build()
        succeeded = true
        return BuiltDeviceRequestResult(
            deviceRequest = built,
            docEncryptionPrivateKeys = docEncryptionPrivateKeys,
            previewPlaceholderUsed = previewPlaceholderUsed,
        )
    } finally {
        if (!succeeded) {
            docEncryptionPrivateKeys.values.forEach { key ->
                try {
                    key.close()
                } catch (_: Throwable) {
                }
            }
        }
    }
}

/**
 * Serializes [DeviceRequestConfig] to JSON (stripping private key material for shareable links & logs).
 */
fun deviceRequestConfigToJsonString(config: DeviceRequestConfig): String =
    Json.encodeToString(JsonObject.serializer(), deviceRequestConfigToJsonObject(config))

fun deviceRequestConfigToJsonObject(config: DeviceRequestConfig): JsonObject = buildJsonObject {
    put("title", config.title)
    put("versionMode", config.versionMode)
    put("deviceRequestInfoEnabled", config.deviceRequestInfoEnabled)
    config.rawDeviceRequestCdnOverride?.let { raw ->
        if (!containsPrivateKeyMaterial(raw)) {
            put("rawDeviceRequestCdnOverride", raw)
        }
    }
    putJsonArray("readerAuthAllKeyRefs") {
        config.readerAuthAllKeyRefs.forEach { add(it) }
    }
    putJsonArray("deviceRequestOtherInfo") {
        config.deviceRequestOtherInfo.forEach { entry ->
            addJsonObject {
                put("key", entry.key)
                put("cdnValue", entry.cdnValue)
            }
        }
    }
    putJsonArray("useCases") {
        config.useCases.forEach { uc ->
            addJsonObject {
                put("mandatory", uc.mandatory)
                putJsonArray("documentSets") {
                    uc.documentSets.forEach { ds ->
                        addJsonArray { ds.docRequestIds.forEach { add(it) } }
                    }
                }
                putJsonArray("purposeHints") {
                    uc.purposeHints.forEach { h ->
                        addJsonObject {
                            put("namespace", h.namespace)
                            put("code", h.code)
                        }
                    }
                }
            }
        }
    }
    putJsonArray("docRequests") {
        config.docRequests.forEach { dr ->
            addJsonObject {
                put("docType", dr.docType)
                put("docFormat", dr.docFormat)
                put("uniqueDocSetRequired", dr.uniqueDocSetRequired)
                put("maximumResponseSize", dr.maximumResponseSize)
                put("nonKeyBoundSupported", dr.nonKeyBoundSupported)
                put("zkEnabled", dr.zkEnabled)
                put("zkRequired", dr.zkRequired)
                putJsonArray("selectedZkCircuitIds") { dr.selectedZkCircuitIds.forEach { add(it) } }
                put("issuerIdentifiersHex", dr.issuerIdentifiersHex)
                dr.readerAuthKeyRef?.let { put("readerAuthKeyRef", it) }
                putJsonObject("encryption") {
                    put("enabled", dr.encryption.enabled)
                    put("mode", dr.encryption.mode)
                    put("ephemeralCurve", dr.encryption.ephemeralCurve)
                    put("ephemeralAttachSelfSignedCert", dr.encryption.ephemeralAttachSelfSignedCert)
                    val safePubText = if (containsPrivateKeyMaterial(dr.encryption.customPublicKeyText)) {
                        ""
                    } else {
                        dr.encryption.customPublicKeyText
                    }
                    put("customPublicKeyText", safePubText)
                    val safeCertChainPem = if (containsPrivateKeyMaterial(dr.encryption.customCertChainPem)) {
                        ""
                    } else {
                        dr.encryption.customCertChainPem
                    }
                    put("customCertChainPem", safeCertChainPem)
                    put("nonceHex", dr.encryption.nonceHex)
                    put("matchSameDocuments", dr.encryption.matchSameDocuments)
                    putJsonArray("otherInfo") {
                        dr.encryption.otherInfo.forEach { o ->
                            addJsonObject {
                                put("key", o.key)
                                put("cdnValue", o.cdnValue)
                            }
                        }
                    }
                }
                putJsonArray("namespaces") {
                    dr.namespaces.forEach { ns ->
                        addJsonObject {
                            put("name", ns.name)
                            putJsonArray("elements") {
                                ns.elements.forEach { el ->
                                    addJsonObject {
                                        put("name", el.name)
                                        put("intentToRetain", el.intentToRetain)
                                    }
                                }
                            }
                        }
                    }
                }
                putJsonArray("transactionData") {
                    dr.transactionData.forEach { tx ->
                        addJsonObject {
                            put("typeIdentifier", tx.typeIdentifier)
                            put("displayName", tx.displayName)
                            put("cdnText", tx.cdnText)
                        }
                    }
                }
                putJsonArray("alternativeDataElements") {
                    dr.alternativeDataElements.forEach { alt ->
                        addJsonObject {
                            putJsonObject("requestedElement") {
                                put("namespace", alt.requestedElement.namespace)
                                put("elementIdentifier", alt.requestedElement.elementIdentifier)
                            }
                            putJsonArray("alternativeSets") {
                                alt.alternativeSets.forEach { set ->
                                    addJsonArray {
                                        set.forEach { ref ->
                                            addJsonObject {
                                                put("namespace", ref.namespace)
                                                put("elementIdentifier", ref.elementIdentifier)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                putJsonArray("dataElementIdentifierMapping") {
                    dr.dataElementIdentifierMapping.forEach { m ->
                        addJsonObject {
                            put("dataElementName", m.dataElementName)
                            put("jsonPathText", m.jsonPathText)
                        }
                    }
                }
                putJsonArray("otherInfo") {
                    dr.otherInfo.forEach { o ->
                        addJsonObject {
                            put("key", o.key)
                            put("cdnValue", o.cdnValue)
                        }
                    }
                }
            }
        }
    }
}

private const val MAX_TEMPLATE_JSON_CHARS = 256 * 1024

fun deviceRequestConfigFromJsonString(raw: String): DeviceRequestConfig {
    require(raw.length <= MAX_TEMPLATE_JSON_CHARS) {
        "Template JSON exceeds maximum allowed size (${MAX_TEMPLATE_JSON_CHARS} chars)"
    }
    validateJsonNestingDepth(raw)
    val obj = Json.parseToJsonElement(raw).jsonObject
    val rawDocRequests = obj["docRequests"]?.jsonArray ?: emptyList()
    require(rawDocRequests.size <= 16) { "Template contains too many DocRequests (max 16)" }
    val docRequests = rawDocRequests.map { elem ->
        val dObj = elem.jsonObject
        val encObj = dObj["encryption"]?.jsonObject
        val encryption = if (encObj != null) {
            val rawCustomPub = encObj["customPublicKeyText"]?.jsonPrimitive?.content ?: ""
            require(!containsPrivateKeyMaterial(rawCustomPub)) {
                "Template customPublicKeyText must not contain private key material"
            }
            val rawCustomCertChain = encObj["customCertChainPem"]?.jsonPrimitive?.content ?: ""
            require(!containsPrivateKeyMaterial(rawCustomCertChain)) {
                "Template customCertChainPem must not contain private key material"
            }
            val encOtherInfo = encObj["otherInfo"]?.jsonArray?.map { oEl ->
                val oObj = oEl.jsonObject
                OtherInfoEntryConfig(
                    key = oObj["key"]?.jsonPrimitive?.content ?: "",
                    cdnValue = oObj["cdnValue"]?.jsonPrimitive?.content ?: "",
                )
            } ?: emptyList()
            DocEncryptionConfig(
                enabled = encObj["enabled"]?.jsonPrimitive?.booleanOrNull ?: false,
                mode = encObj["mode"]?.jsonPrimitive?.content ?: "ephemeral",
                ephemeralCurve = encObj["ephemeralCurve"]?.jsonPrimitive?.content ?: EcCurve.P256.name,
                ephemeralAttachSelfSignedCert =
                    encObj["ephemeralAttachSelfSignedCert"]?.jsonPrimitive?.booleanOrNull ?: false,
                customPublicKeyText = rawCustomPub,
                customCertChainPem = rawCustomCertChain,
                nonceHex = encObj["nonceHex"]?.jsonPrimitive?.content ?: "",
                matchSameDocuments = encObj["matchSameDocuments"]?.jsonPrimitive?.content ?: "",
                otherInfo = encOtherInfo,
            )
        } else {
            DocEncryptionConfig()
        }
        val rawNamespaces = dObj["namespaces"]?.jsonArray ?: emptyList()
        require(rawNamespaces.size <= 32) { "DocRequest contains too many namespaces (max 32)" }
        val namespaces = rawNamespaces.map { nsElem ->
            val nsObj = nsElem.jsonObject
            val rawElements = nsObj["elements"]?.jsonArray ?: emptyList()
            require(rawElements.size <= 128) { "Namespace contains too many data elements (max 128)" }
            NamespaceConfig(
                name = nsObj["name"]?.jsonPrimitive?.content ?: "",
                elements = rawElements.map { el ->
                    val elObj = el.jsonObject
                    DataElementConfig(
                        name = elObj["name"]?.jsonPrimitive?.content ?: "",
                        intentToRetain = elObj["intentToRetain"]?.jsonPrimitive?.booleanOrNull ?: false,
                    )
                },
            )
        }
        val rawTxData = dObj["transactionData"]?.jsonArray ?: emptyList()
        require(rawTxData.size <= 16) { "DocRequest contains too many transactionData items (max 16)" }
        val txData = rawTxData.map { txEl ->
            val tObj = txEl.jsonObject
            val rawCdnText = tObj["cdnText"]?.jsonPrimitive?.content ?: ""
            val rawCborHex = tObj["cborHex"]?.jsonPrimitive?.content ?: ""
            val (canonicalCdnText, derivedCborHex) = if (rawCdnText.isNotBlank()) {
                val parsed = Cdn.parse(rawCdnText.trim())
                rawCdnText to Cbor.encode(parsed).toHex()
            } else if (rawCborHex.isNotBlank()) {
                val parsed = Cbor.decode(rawCborHex.trim().fromHex())
                Cdn.encode(parsed, CdnGeneratorOptions.Pretty) to Cbor.encode(parsed).toHex()
            } else {
                "" to ""
            }
            TransactionDataEntryConfig(
                typeIdentifier = tObj["typeIdentifier"]?.jsonPrimitive?.content ?: "",
                displayName = tObj["displayName"]?.jsonPrimitive?.content ?: "",
                cborHex = derivedCborHex,
                cdnText = canonicalCdnText,
            )
        }
        val rawAlts = dObj["alternativeDataElements"]?.jsonArray ?: emptyList()
        require(rawAlts.size <= 16) { "DocRequest contains too many alternativeDataElements entries (max 16)" }
        val alts = rawAlts.map { altEl ->
            val aObj = altEl.jsonObject
            val reqObj = aObj["requestedElement"]?.jsonObject
            AlternativeDataElementConfig(
                requestedElement = ElementRefConfig(
                    namespace = reqObj?.get("namespace")?.jsonPrimitive?.content ?: "",
                    elementIdentifier = reqObj?.get("elementIdentifier")?.jsonPrimitive?.content ?: "",
                ),
                alternativeSets = aObj["alternativeSets"]?.jsonArray?.map { setEl ->
                    setEl.jsonArray.map { refEl ->
                        val rObj = refEl.jsonObject
                        ElementRefConfig(
                            namespace = rObj["namespace"]?.jsonPrimitive?.content ?: "",
                            elementIdentifier = rObj["elementIdentifier"]?.jsonPrimitive?.content ?: "",
                        )
                    }
                } ?: emptyList(),
            )
        } ?: emptyList()
        val mappings = dObj["dataElementIdentifierMapping"]?.jsonArray?.map { mEl ->
            val mObj = mEl.jsonObject
            MappingEntryConfig(
                dataElementName = mObj["dataElementName"]?.jsonPrimitive?.content ?: "",
                jsonPathText = mObj["jsonPathText"]?.jsonPrimitive?.content ?: "",
            )
        } ?: emptyList()
        val rawOtherInfo = dObj["otherInfo"]?.jsonArray ?: emptyList()
        require(rawOtherInfo.size <= 32) { "DocRequest contains too many otherInfo entries (max 32)" }
        val otherInfo = rawOtherInfo.map { oEl ->
            val oObj = oEl.jsonObject
            OtherInfoEntryConfig(
                key = oObj["key"]?.jsonPrimitive?.content ?: "",
                cdnValue = oObj["cdnValue"]?.jsonPrimitive?.content ?: "",
            )
        }

        val rawIssuerIdentifiersHex = dObj["issuerIdentifiersHex"]?.jsonPrimitive?.content ?: ""
        val normalizedIssuerIdentifiersHex = if (rawIssuerIdentifiersHex.isBlank()) {
            ""
        } else {
            parseIssuerIdentifiersHexList(rawIssuerIdentifiersHex).joinToString("\n")
        }

        DocRequestConfig(
            docType = dObj["docType"]?.jsonPrimitive?.content ?: "org.iso.18013.5.1.mDL",
            namespaces = namespaces,
            docFormat = dObj["docFormat"]?.jsonPrimitive?.content ?: "",
            uniqueDocSetRequired = dObj["uniqueDocSetRequired"]?.jsonPrimitive?.content ?: "default",
            maximumResponseSize = dObj["maximumResponseSize"]?.jsonPrimitive?.content ?: "",
            nonKeyBoundSupported = dObj["nonKeyBoundSupported"]?.jsonPrimitive?.content ?: "default",
            zkEnabled = dObj["zkEnabled"]?.jsonPrimitive?.booleanOrNull ?: false,
            zkRequired = dObj["zkRequired"]?.jsonPrimitive?.booleanOrNull ?: false,
            selectedZkCircuitIds = dObj["selectedZkCircuitIds"]?.jsonArray?.map { it.jsonPrimitive.content }?.toSet()
                ?: emptySet(),
            issuerIdentifiersHex = normalizedIssuerIdentifiersHex,
            encryption = encryption,
            transactionData = txData,
            alternativeDataElements = alts,
            dataElementIdentifierMapping = mappings,
            otherInfo = otherInfo,
            readerAuthKeyRef = dObj["readerAuthKeyRef"]?.jsonPrimitive?.content,
        )
    }

    val rawUseCases = obj["useCases"]?.jsonArray ?: emptyList()
    require(rawUseCases.size <= 16) { "Template contains too many useCases (max 16)" }
    val useCases = rawUseCases.map { ucEl ->
        val uObj = ucEl.jsonObject
        UseCaseConfig(
            mandatory = uObj["mandatory"]?.jsonPrimitive?.booleanOrNull ?: true,
            documentSets = uObj["documentSets"]?.jsonArray?.map { dsEl ->
                DocumentSetConfig(dsEl.jsonArray.mapNotNull { it.jsonPrimitive.intOrNull })
            } ?: emptyList(),
            purposeHints = (uObj["purposeHints"]?.jsonArray ?: emptyList()).also { arr ->
                require(arr.size <= 16) { "Template contains too many purposeHints in a UseCase (max 16)" }
            }.map { hEl ->
                val hObj = hEl.jsonObject
                PurposeHintConfig(
                    namespace = hObj["namespace"]?.jsonPrimitive?.takeIf { it.isString }?.content ?: "",
                    code = hObj["code"]?.jsonPrimitive?.intOrNull ?: 1,
                )
            },
        )
    }

    val rawDevOtherInfo = obj["deviceRequestOtherInfo"]?.jsonArray ?: emptyList()
    require(rawDevOtherInfo.size <= 32) { "Template contains too many deviceRequestOtherInfo entries (max 32)" }
    val devOtherInfo = rawDevOtherInfo.map { oEl ->
        val oObj = oEl.jsonObject
        OtherInfoEntryConfig(
            key = oObj["key"]?.jsonPrimitive?.content ?: "",
            cdnValue = oObj["cdnValue"]?.jsonPrimitive?.content ?: "",
        )
    }

    val legacyUseReaderAuthAll = obj["useReaderAuthAll"]?.jsonPrimitive?.booleanOrNull
    val parsedReaderAuthAllKeyRefs = if (legacyUseReaderAuthAll == false) {
        emptyList()
    } else {
        obj["readerAuthAllKeyRefs"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList()
    }

    val rawVersionMode = obj["versionMode"]?.jsonPrimitive?.content
    val normalizedVersionMode = if (rawVersionMode == "1.0") "1.0" else "1.1"
    val parsedDeviceRequestInfoEnabled = obj["deviceRequestInfoEnabled"]?.jsonPrimitive?.booleanOrNull
        ?: (normalizedVersionMode != "1.0")
    val rawDeviceRequestCdnOverride = (obj["rawDeviceRequestCdnOverride"] as? JsonPrimitive)
        ?.takeIf { it.isString }
        ?.content
        ?.also { rawCdn ->
            require(rawCdn.length <= MAX_DEVICE_REQUEST_INPUT_CHARS) {
                "rawDeviceRequestCdnOverride exceeds maximum allowed size ($MAX_DEVICE_REQUEST_INPUT_CHARS chars)"
            }
            require(!containsPrivateKeyMaterial(rawCdn)) {
                "Template rawDeviceRequestCdnOverride must not contain private key material"
            }
        }

    return DeviceRequestConfig(
        title = obj["title"]?.jsonPrimitive?.content ?: "Template Request",
        versionMode = normalizedVersionMode,
        docRequests = docRequests,
        deviceRequestInfoEnabled = parsedDeviceRequestInfoEnabled,
        useCases = useCases,
        deviceRequestOtherInfo = devOtherInfo,
        readerAuthAllKeyRefs = parsedReaderAuthAllKeyRefs,
        rawDeviceRequestCdnOverride = rawDeviceRequestCdnOverride,
    )
}

/**
 * Helper to construct default CBOR payload for [PaymentTransaction].
 */
fun buildPaymentTransactionCbor(
    transactionId: String,
    currency: String,
    amount: Double,
    payeeName: String,
    payeeId: String,
    tipRequested: Boolean,
): DataItem = PaymentTransaction.serializeIso18013Request(
    PaymentTransaction.Payload(
        transactionId = transactionId,
        currency = currency,
        amount = amount,
        payee = PaymentTransaction.Payee(name = payeeName, id = payeeId),
        tipRequested = if (tipRequested) true else null,
    )
)

/**
 * Helper to construct default CBOR payload for [PingTransaction].
 */
fun buildPingTransactionCbor(
    text: String,
    blobHex: String,
): DataItem = PingTransaction.serializeIso18013Request(
    PingTransaction.Payload(
        string = text.takeIf { it.isNotEmpty() },
        blob = blobHex.trim().takeIf { it.isNotEmpty() }?.let { ByteString(it.fromHex()) },
    )
)

/**
 * Helper to construct default CBOR payload for [TextAcceptanceTransaction].
 */
fun buildTextAcceptanceTransactionCbor(
    summary: String,
    text: String,
): DataItem = TextAcceptanceTransaction.serializeIso18013Request(
    TextAcceptanceTransaction.Payload(
        summary = summary,
        text = text,
    )
)

/**
 * Generates an ephemeral single-use self-signed reader authentication key and X.509 certificate
 * with the ISO 18013-5 mDL Reader Auth extended key usage and an optional `dNSName` SAN extension.
 */
suspend fun generateSelfSignedReaderKey(
    id: String,
    label: String,
    algorithm: Algorithm,
    subjectCn: String = "Multipaz Single-Use Reader",
    autoRotate: Boolean = true,
    dnsName: String? = null,
): EphemeralReaderKey {
    val privateKey: PrivateKey = when (algorithm) {
        Algorithm.ESP256 -> Crypto.createEcPrivateKey(EcCurve.P256)
        Algorithm.ESP384 -> Crypto.createEcPrivateKey(EcCurve.P384)
        Algorithm.ESP512 -> Crypto.createEcPrivateKey(EcCurve.P521)
        Algorithm.ED25519 -> Crypto.createEcPrivateKey(EcCurve.ED25519)
        Algorithm.ML_DSA_44,
        Algorithm.ML_DSA_65,
        Algorithm.ML_DSA_87 -> Crypto.createMlDsaPrivateKey(algorithm)
        Algorithm.ML_DSA_44_ES256,
        Algorithm.ML_DSA_65_ES384,
        Algorithm.ML_DSA_87_ES384 -> Crypto.createHybridPrivateKey(algorithm)
        else -> throw IllegalArgumentException("Unsupported algorithm for self-signed reader key: ${algorithm.name}")
    }
    val signingKey = AsymmetricKey.anonymous(privateKey, algorithm)
    val now = Clock.System.now()
    val cleanCn = subjectCn.trim().ifEmpty { "Multipaz Single-Use Reader" }.replace(",", " ")
    val cleanDns = dnsName?.trim()?.takeIf { it.isNotEmpty() }?.replace(Regex("[\\r\\n\\u0000\\s]"), "")
    val subject = X500Name.fromName("CN=$cleanCn, O=Multipaz Tools Verifier")
    val certBuilder = X509Cert.Builder(
        publicKey = privateKey.publicKey,
        signingKey = signingKey,
        serialNumber = ASN1Integer.fromRandom(128),
        subject = subject,
        issuer = subject,
        validFrom = now - 5.minutes,
        validUntil = now + 7.days,
    )
        .includeSubjectKeyIdentifier(true)
        .includeAuthorityKeyIdentifierAsSubjectKeyIdentifier(true)
        .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        .addExtension(
            OID.X509_EXTENSION_EXTENDED_KEY_USAGE.oid,
            false,
            ASN1.encode(ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.ISO_18013_5_MDL_READER_AUTH.oid)))),
        )
    if (!cleanDns.isNullOrEmpty()) {
        certBuilder.addExtension(
            OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
            false,
            ASN1.encode(
                ASN1Sequence(
                    listOf(
                        ASN1TaggedObject(
                            ASN1TagClass.CONTEXT_SPECIFIC,
                            ASN1Encoding.PRIMITIVE,
                            2, // dNSName
                            cleanDns.encodeToByteArray(),
                        )
                    )
                )
            ),
        )
    }
    val cert = certBuilder.build()

    return EphemeralReaderKey(
        id = id,
        label = label,
        algorithm = algorithm,
        privateKey = privateKey,
        certChain = X509CertChain(listOf(cert)),
        autoRotate = autoRotate,
    )
}
