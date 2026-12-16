@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.io.encoding.ExperimentalEncodingApi::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.Hpke
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.buildAuthorizationRequest
import org.multipaz.certifiedkeys.CertifiedKey
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.tools.frontend.verifier.BuiltInPoolStatus
import org.multipaz.tools.frontend.verifier.EphemeralReaderKey
import org.multipaz.tools.frontend.verifier.ImportedReaderKey
import org.multipaz.tools.frontend.verifier.containsPrivateKeyMaterial
import org.multipaz.tools.frontend.verifier.defaultVerifierZkSystemRepository
import org.multipaz.tools.frontend.verifier.newUiId
import org.multipaz.tools.frontend.verifier.validateJsonNestingDepth
import org.multipaz.tools.frontend.verifier.validateOpenId4VpScheme
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerifierIdentity
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

internal const val MAX_OPENID4VP_TEMPLATE_JSON_CHARS = 64 * 1024
internal const val MAX_OPENID4VP_IMPORT_CHARS = 128 * 1024
internal const val MAX_OPENID4VP_JSON_NESTING_DEPTH = 32
internal const val MAX_OPENID4VP_ENCRYPTION_KEYS = 8
internal const val MAX_OPENID4VP_CLAIM_FILTER_VALUES = 32
internal const val MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS = 32
internal const val MAX_OPENID4VP_EXPECTED_ORIGINS = 16
internal const val MAX_OPENID4VP_ADDITIONAL_CLAIMS = 32
internal const val MAX_OPENID4VP_ADDITIONAL_CLAIM_VALUE_CHARS = 16 * 1024

/**
 * Standard OpenID4VP Request Object / JWT claim names managed by dedicated builder fields.
 */
val OPENID4VP_STANDARD_CLAIM_NAMES: Set<String> = setOf(
    "response_type",
    "response_mode",
    "response_uri",
    "client_id",
    "dcql_query",
    "nonce",
    "state",
    "client_metadata",
    "transaction_data",
    "expected_origins",
    "wallet_nonce",
    "iat",
    "nbf",
    "exp",
    "aud",
    "redirect_uri",
)

private val BASE64URL_UNPADDED_REGEX = Regex("^[A-Za-z0-9_-]+$")

private const val PREFIX_BUILTIN = "builtin:"
private const val PREFIX_IMPORTED = "imported:"
private const val PREFIX_AUTO = "auto:"

private val COMPACT_JWS_PATTERN = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")

/**
 * Transport mechanism used by the OpenID4VP Verifier.
 */
enum class OpenId4VpTransportMode(val label: String) {
    W3C_DC_API("W3C Digital Credentials API"),
    URI_SCHEME("URI Scheme (direct_post)"),
}

/**
 * Request signature mode supported by the OpenID4VP Verifier.
 */
enum class OpenId4VpRequestAuthMode(val label: String) {
    UNSIGNED("Unsigned Request"),
    SIGNED("Signed Request (JWS)"),
    MULTISIGNED("Multisigned JWS"),
}

/**
 * OpenID4VP Client Identifier Prefix for X.509-backed verifiers.
 */
enum class OpenId4VpClientIdPrefix(val wirePrefix: String, val label: String) {
    X509_SAN_DNS("x509_san_dns", "x509_san_dns:"),
    X509_HASH("x509_hash", "x509_hash:"),
}

/**
 * Request passing mode when invoking wallets via URI Scheme (`direct_post` / `direct_post.jwt`).
 */
enum class OpenId4VpUriRequestPassingMode(
    val label: String,
    val serverMode: String,
    val requestUriMethod: String?,
) {
    REQUEST_URI_GET("request_uri (GET)", "get", "get"),
    REQUEST_URI_POST("request_uri (POST)", "post", "post"),
    REQUEST_URI_OMIT_METHOD("request_uri (Omit Method)", "get", null),
    BY_VALUE("request= (By Value)", "by_value", null),
}

/**
 * Supported DCQL credential formats in the OpenID4VP Verifier.
 */
enum class OpenId4VpCredentialFormat(val wireValue: String, val label: String) {
    MSO_MDOC("mso_mdoc", "ISO mdoc"),
    MSO_MDOC_ZK("mso_mdoc_zk", "ISO mdoc ZKP"),
    DC_SD_JWT("dc+sd-jwt", "SD-JWT VC"),
}

/**
 * Draft of a single DCQL claim request, including optional `values` value-matching constraints.
 */
data class OpenId4VpClaimDraft(
    val id: String,
    val path: List<String>,
    val intentToRetain: Boolean = false,
    val values: List<JsonPrimitive> = emptyList(),
)

/**
 * Parses a typed DCQL claim value filter (`"string"`, `"boolean"`, or `"number"`) into a JSON primitive.
 */
fun parseOpenId4VpClaimValue(rawText: String, valueType: String): JsonPrimitive =
    when (valueType) {
        "string" -> {
            require(rawText.isNotEmpty()) { "String value must not be empty" }
            JsonPrimitive(rawText)
        }
        "boolean" -> when (rawText.trim().lowercase()) {
            "true" -> JsonPrimitive(true)
            "false" -> JsonPrimitive(false)
            else -> throw IllegalArgumentException("Boolean value must be 'true' or 'false'")
        }
        "number" -> {
            val trimmed = rawText.trim()
            trimmed.toLongOrNull()?.let { return JsonPrimitive(it) }
            val dbl = trimmed.toDoubleOrNull()
                ?.takeIf { it.isFinite() }
                ?: throw IllegalArgumentException("Enter a valid finite number")
            JsonPrimitive(dbl)
        }
        else -> throw IllegalArgumentException("Unsupported claim filter value type '$valueType'")
    }

/**
 * Formats a DCQL claim filter [JsonPrimitive] for compact UI display.
 */
fun formatClaimFilterValue(value: JsonPrimitive): String =
    if (value.isString) "\"${value.content}\"" else value.content

/**
 * Validates an unpadded base64url Subject/Authority Key Identifier for DCQL `trusted_authorities`
 * and returns its canonical base64url representation.
 */
fun validateBase64UrlAki(raw: String): String {
    val clean = raw.trim()
    require(clean.isNotEmpty() && BASE64URL_UNPADDED_REGEX.matches(clean)) {
        "AKI must be unpadded base64url characters (A-Z, a-z, 0-9, '-', '_')"
    }
    val decoded = try {
        clean.fromBase64Url()
    } catch (e: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid base64url AKI: ${e.message}")
    }
    require(decoded.size in 1..128) {
        "Decoded AKI must be between 1 and 128 bytes"
    }
    return decoded.toBase64Url()
}

/**
 * Parses a custom OpenID4VP top-level claim JSON value with size and nesting-depth bounds.
 */
fun parseOpenId4VpAdditionalClaimValue(rawJson: String): JsonElement {
    val trimmed = rawJson.trim()
    require(trimmed.isNotEmpty()) { "Custom claim JSON value must not be empty" }
    require(trimmed.length <= MAX_OPENID4VP_ADDITIONAL_CLAIM_VALUE_CHARS) {
        "Custom claim value exceeds $MAX_OPENID4VP_ADDITIONAL_CLAIM_VALUE_CHARS characters"
    }
    validateJsonNestingDepth(trimmed, MAX_OPENID4VP_JSON_NESTING_DEPTH)
    return Json.parseToJsonElement(trimmed)
}

private val INVALID_DCQL_CLAIM_ID_CHARS = Regex("[^A-Za-z0-9_-]")

/**
 * Derives a default DCQL claim identifier from [path] using the data element name for ISO mdoc
 * queries (`isMdoc = true`) or the `_`-joined path for JSON / SD-JWT VC queries (`isMdoc = false`),
 * sanitized to valid DCQL identifier characters (`[A-Za-z0-9_-]`) and falling back to
 * `claim_<index>` only if the derived identifier is empty.
 */
fun defaultOpenId4VpClaimId(
    path: List<String>,
    isMdoc: Boolean,
    index: Int,
): String {
    val raw = if (isMdoc) path.lastOrNull().orEmpty() else path.joinToString("_")
    return raw.trim()
        .replace(INVALID_DCQL_CLAIM_ID_CHARS, "_")
        .trim('_')
        .ifEmpty { "claim_$index" }
}

/**
 * Returns the effective DCQL claim identifier for [claim] at [index], deriving a readable default
 * from [claim.path] via [defaultOpenId4VpClaimId] when [claim.id] is blank.
 */
fun effectiveOpenId4VpClaimId(
    claim: OpenId4VpClaimDraft,
    index: Int,
    isMdoc: Boolean = false,
): String = claim.id.trim().ifEmpty { defaultOpenId4VpClaimId(claim.path, isMdoc, index) }

/**
 * Generates a unique, DCQL-valid claim identifier sanitized from [baseId] against [existingClaims].
 */
fun uniqueOpenId4VpClaimId(
    baseId: String,
    existingClaims: List<OpenId4VpClaimDraft>,
    excludeIndex: Int = -1,
    isMdoc: Boolean = false,
): String {
    val sanitized = baseId.trim()
        .replace(INVALID_DCQL_CLAIM_ID_CHARS, "_")
        .trim('_')
        .ifEmpty { "claim" }
    val used = existingClaims.mapIndexedNotNull { i, claim ->
        if (i == excludeIndex) null else effectiveOpenId4VpClaimId(claim, i, isMdoc = isMdoc)
    }.toSet()
    if (sanitized !in used) return sanitized
    var suffix = 2
    while ("${sanitized}_$suffix" in used) {
        suffix++
    }
    return "${sanitized}_$suffix"
}

/**
 * Ensures every entry in [claims] has a non-blank, unique, DCQL-valid `id`.
 */
fun ensureUniqueClaimIds(
    claims: List<OpenId4VpClaimDraft>,
    isMdoc: Boolean = false,
): List<OpenId4VpClaimDraft> {
    val used = mutableSetOf<String>()
    return claims.mapIndexed { idx, claim ->
        val raw = effectiveOpenId4VpClaimId(claim, idx, isMdoc = isMdoc)
        val sanitized = raw
            .replace(INVALID_DCQL_CLAIM_ID_CHARS, "_")
            .trim('_')
            .ifEmpty { "claim_$idx" }
        var candidate = sanitized
        var suffix = 2
        while (candidate in used) {
            candidate = "${sanitized}_$suffix"
            suffix++
        }
        used += candidate
        if (claim.id == candidate) claim else claim.copy(id = candidate)
    }
}

/**
 * Filters [claimSets] to remove claim IDs no longer present in [claims] and drops any empty sets.
 */
fun pruneClaimSetsForClaims(
    claims: List<OpenId4VpClaimDraft>,
    claimSets: List<List<String>>,
    isMdoc: Boolean = false,
): List<List<String>> {
    if (claimSets.isEmpty()) return emptyList()
    val validIds = claims.mapIndexed { i, c -> effectiveOpenId4VpClaimId(c, i, isMdoc = isMdoc) }.toSet()
    return claimSets
        .map { set -> set.filter { it in validIds }.distinct() }
        .filter { it.isNotEmpty() }
}

/**
 * Updates [claimSets] references when a claim identifier changes from [oldId] to [newId].
 */
fun renameClaimIdInClaimSets(
    claimSets: List<List<String>>,
    oldId: String,
    newId: String,
): List<List<String>> {
    if (claimSets.isEmpty() || oldId.isBlank() || newId.isBlank() || oldId == newId) {
        return claimSets
    }
    return claimSets
        .map { set -> set.map { if (it == oldId) newId else it }.distinct() }
        .filter { it.isNotEmpty() }
}

/**
 * Filters [credentialSets] to remove credential IDs no longer present in [credentials] and drops
 * any options or sets that become empty.
 */
fun pruneCredentialSetsForCredentials(
    credentials: List<OpenId4VpCredentialQueryDraft>,
    credentialSets: List<OpenId4VpCredentialSetDraft>,
): List<OpenId4VpCredentialSetDraft> {
    if (credentialSets.isEmpty()) return emptyList()
    val validIds = credentials.map { it.id.trim() }.filter { it.isNotEmpty() }.toSet()
    return credentialSets.mapNotNull { cset ->
        val nextOpts = cset.options
            .map { opt -> opt.filter { it in validIds }.distinct() }
            .filter { it.isNotEmpty() }
        if (nextOpts.isEmpty()) null else cset.copy(options = nextOpts)
    }
}

/**
 * Updates [credentialSets] references when a credential query ID changes from [oldId] to [newId].
 */
fun renameCredentialIdInCredentialSets(
    credentialSets: List<OpenId4VpCredentialSetDraft>,
    oldId: String,
    newId: String,
): List<OpenId4VpCredentialSetDraft> {
    val cleanOld = oldId.trim()
    val cleanNew = newId.trim()
    if (credentialSets.isEmpty() || cleanOld.isBlank() || cleanNew.isBlank() || cleanOld == cleanNew) {
        return credentialSets
    }
    return credentialSets.mapNotNull { cset ->
        val nextOpts = cset.options
            .map { opt -> opt.map { if (it == cleanOld) cleanNew else it }.distinct() }
            .filter { it.isNotEmpty() }
        if (nextOpts.isEmpty()) null else cset.copy(options = nextOpts)
    }
}

/**
 * Updates [transactionData] references when a credential query ID changes from [oldId] to [newId],
 * rewriting both `credentialIds` and any `"credential_ids"` array inside valid `jsonPayload` JSON.
 */
fun renameCredentialIdInTransactionData(
    transactionData: List<OpenId4VpTransactionDataDraft>,
    oldId: String,
    newId: String,
): List<OpenId4VpTransactionDataDraft> {
    val cleanOld = oldId.trim()
    val cleanNew = newId.trim()
    if (transactionData.isEmpty() || cleanOld.isBlank() || cleanNew.isBlank() || cleanOld == cleanNew) {
        return transactionData
    }
    return transactionData.map { tx ->
        val nextCredIds = tx.credentialIds.map { if (it == cleanOld) cleanNew else it }.distinct()
        val updatedPayload = runCatching { Json.parseToJsonElement(tx.jsonPayload) as? JsonObject }
            .getOrNull()
            ?.let { obj ->
                val arr = obj["credential_ids"] as? JsonArray ?: return@let null
                val hasMatch = arr.any { elem ->
                    (elem as? JsonPrimitive)?.let { it.isString && it.content == cleanOld } == true
                }
                if (!hasMatch) return@let null
                val mappedArr = JsonArray(
                    arr.map { elem ->
                        val prim = elem as? JsonPrimitive
                        if (prim != null && prim.isString && prim.content == cleanOld) {
                            JsonPrimitive(cleanNew)
                        } else {
                            elem
                        }
                    }.distinct()
                )
                val rebuilt = buildJsonObject {
                    obj.forEach { (key, value) ->
                        put(key, if (key == "credential_ids") mappedArr else value)
                    }
                }
                Json.encodeToString(JsonObject.serializer(), rebuilt)
            }
        tx.copy(
            credentialIds = nextCredIds,
            jsonPayload = updatedPayload ?: tx.jsonPayload,
        )
    }
}

/**
 * Formats a human-readable boolean summary of a DCQL `credential_sets[]` entry, e.g.
 * `"Required: (mdl AND photoid) OR pid"`.
 */
fun formatCredentialSetSummary(set: OpenId4VpCredentialSetDraft): String {
    val prefix = if (set.required) "Required: " else "Optional: "
    val body = set.options.joinToString(" OR ") { opt ->
        if (opt.size > 1 && set.options.size > 1) {
            "(${opt.joinToString(" AND ")})"
        } else {
            opt.joinToString(" AND ")
        }
    }
    return prefix + body
}

/**
 * Draft of a single DCQL credential query (`credentials[]` entry).
 */
data class OpenId4VpCredentialQueryDraft(
    val id: String,
    val format: OpenId4VpCredentialFormat = OpenId4VpCredentialFormat.MSO_MDOC,
    val docType: String = "",
    val vctValues: List<String> = emptyList(),
    val keyBindingRequired: Boolean = true,
    val multiple: Boolean = false,
    val zkSystemSpecIds: List<String> = emptyList(),
    val claims: List<OpenId4VpClaimDraft> = emptyList(),
    val claimSets: List<List<String>> = emptyList(),
    val trustedAuthorityAkis: List<String> = emptyList(),
)

/**
 * Draft of a DCQL `credential_sets[]` entry.
 */
data class OpenId4VpCredentialSetDraft(
    val id: String,
    val options: List<List<String>>,
    val required: Boolean = true,
)

/**
 * Draft of an OpenID4VP `transaction_data` entry.
 */
data class OpenId4VpTransactionDataDraft(
    val id: String,
    val type: String,
    val credentialIds: List<String>,
    val jsonPayload: String,
)

/**
 * Draft entry for an OpenID4VP Request Object signer (`VerifierIdentity`).
 */
data class OpenId4VpSigningEntry(
    val id: String,
    val keyRef: String,
    val clientIdPrefix: OpenId4VpClientIdPrefix = OpenId4VpClientIdPrefix.X509_SAN_DNS,
    val customDnsName: String = "",
)

/**
 * Response encryption key configuration (`client_metadata.jwks[]` entry).
 *
 * Supports `ECDH-ES` (with selectable [curve]) and OpenID4VP 1.1 JOSE-HPKE algorithms
 * (`draft-ietf-jose-hpke-encrypt-22` and `draft-ietf-jose-hpke-pq-pqt-02`, whose KEM determines
 * the key type/curve). Per RFC 7517 Section 5.1 and OpenID4VP 1.0/1.1, key order within
 * `jwks.keys` does not imply preference; the wallet selects any compatible key and verification
 * binds `SessionTranscript` to whichever key the wallet selected.
 */
data class OpenId4VpResponseEncryptionKeyDraft(
    val id: String,
    val curve: EcCurve = EcCurve.P256,
    val kid: String = "",
    val alg: Algorithm = Algorithm.ECDH_ES,
)

/**
 * Public encryption key material, optional JWK `kid`, and JWE `alg` embedded into
 * `client_metadata.jwks`.
 */
data class OpenId4VpResponseEncryptionKeyMaterial(
    val publicKey: PublicKey,
    val kid: String? = null,
    val alg: Algorithm = Algorithm.ECDH_ES,
)

/**
 * Active session response encryption private key paired with its UI spec identifier, `kid`, and
 * JWE `alg`.
 */
data class OpenId4VpSessionEncryptionKey(
    val specId: String,
    val kid: String?,
    val privateKey: PrivateKey,
    val alg: Algorithm = Algorithm.ECDH_ES,
)

/**
 * Configurable COSE signing algorithm allowlists for an ISO mdoc format inside
 * `client_metadata.vp_formats_supported` (`mso_mdoc` or `mso_mdoc_zk`).
 *
 * A `null` list omits the corresponding field (unrestricted), whereas a non-null list advertises
 * those explicit COSE algorithm identifiers.
 */
data class OpenId4VpMdocFormatDraft(
    val issuerAuthAlgValues: List<Int>?,
    val deviceAuthAlgValues: List<Int>?,
)

/**
 * Configurable JOSE signing algorithm allowlists for `dc+sd-jwt` inside
 * `client_metadata.vp_formats_supported`.
 *
 * A `null` list omits the corresponding field (unrestricted), whereas a non-null list advertises
 * those explicit JOSE algorithm names.
 */
data class OpenId4VpSdJwtFormatDraft(
    val sdJwtAlgValues: List<String>?,
    val kbJwtAlgValues: List<String>?,
)

/**
 * Configurable OpenID4VP `client_metadata` options (`vp_formats_supported` and
 * `encrypted_response_enc_values_supported`).
 *
 * Defaults to advertising full support for all JWE `enc`, COSE, and JOSE signing algorithms
 * supported by the current runtime, with `vp_formats_supported` automatically scoped to the
 * credential formats requested in `dcql_query`.
 */
data class OpenId4VpClientMetadataDraft(
    val encryptedResponseEncValues: List<String> = supportedOpenId4VpEncryptionAlgorithms(),
    val autoScopeVpFormats: Boolean = true,
    val includeMsoMdoc: Boolean = true,
    val includeMsoMdocZk: Boolean = true,
    val includeSdJwtVc: Boolean = true,
    val msoMdoc: OpenId4VpMdocFormatDraft = defaultOpenId4VpMsoMdocFormatDraft(),
    val msoMdocZk: OpenId4VpMdocFormatDraft = OpenId4VpMdocFormatDraft(
        issuerAuthAlgValues = null,
        deviceAuthAlgValues = null,
    ),
    val sdJwtVc: OpenId4VpSdJwtFormatDraft = defaultOpenId4VpSdJwtFormatDraft(),
    val otherFormats: Map<String, JsonObject> = emptyMap(),
)

/**
 * Complete mutable workbench draft for constructing an OpenID4VP request.
 *
 * Defaults to JWE response encryption enabled (`encryptResponse = true`), a single P-256 response
 * encryption key, and full algorithm support in `client_metadata`.
 */
data class OpenId4VpRequestDraft(
    val credentials: List<OpenId4VpCredentialQueryDraft> = emptyList(),
    val credentialSets: List<OpenId4VpCredentialSetDraft> = emptyList(),
    val transactionData: List<OpenId4VpTransactionDataDraft> = emptyList(),
    val rawDcqlOverride: String? = null,
    val transportMode: OpenId4VpTransportMode = OpenId4VpTransportMode.W3C_DC_API,
    val authMode: OpenId4VpRequestAuthMode = OpenId4VpRequestAuthMode.SIGNED,
    val signers: List<OpenId4VpSigningEntry> = emptyList(),
    val encryptResponse: Boolean = true,
    val responseEncryptionKeys: List<OpenId4VpResponseEncryptionKeyDraft> = defaultOpenId4VpResponseEncryptionKeys(),
    val clientMetadata: OpenId4VpClientMetadataDraft = OpenId4VpClientMetadataDraft(),
    val requireApv: Boolean = true,
    val includeState: Boolean = true,
    val uriScheme: String = "openid4vp",
    val uriRequestPassingMode: OpenId4VpUriRequestPassingMode = OpenId4VpUriRequestPassingMode.REQUEST_URI_GET,
    val includeExpiration: Boolean = true,
    val expiresInSeconds: Int = 300,
    val audience: String = "https://self-issued.me/v2",
    val expectedOrigins: List<String> = emptyList(),
    val additionalClaims: Map<String, JsonElement> = emptyMap(),
)

/**
 * Returns `true` if advanced Request Object parameters match out-of-the-box defaults.
 */
fun isDefaultOpenId4VpAdvancedRequestParams(draft: OpenId4VpRequestDraft): Boolean =
    draft.includeExpiration &&
        draft.expiresInSeconds == 300 &&
        draft.audience == "https://self-issued.me/v2" &&
        draft.expectedOrigins.isEmpty() &&
        draft.additionalClaims.isEmpty()

/**
 * Result of resolving an X.509-based OpenID4VP `client_id` for a signer key.
 */
data class OpenId4VpClientIdResolution(
    val clientId: String?,
    val warning: String? = null,
    val error: String? = null,
)

/**
 * Resolved signing identity alongside any pending built-in [CertifiedKey] to mark consumed on send.
 */
data class OpenId4VpResolvedSigner(
    val identity: VerifierIdentity?,
    val resolution: OpenId4VpClientIdResolution,
    val pendingBuiltInConsume: Pair<String, CertifiedKey>? = null,
)

/**
 * Returns the ECDH curves advertised in the UI, filtered by browser WebCrypto runtime support.
 */
fun supportedOpenId4VpEncryptionCurves(): List<EcCurve> {
    val preferred = listOf(EcCurve.P256, EcCurve.P384, EcCurve.P521, EcCurve.X25519)
    val filtered = preferred.filter { it in Crypto.supportedCurves }
    return filtered.ifEmpty { listOf(EcCurve.P256) }
}

/**
 * Returns all OpenID4VP JWE response encryption `alg` algorithms selectable in the UI
 * (`ECDH-ES` followed by runtime-supported JOSE-HPKE Integrated and Key Encryption algorithms).
 */
fun supportedOpenId4VpResponseEncryptionAlgs(): List<Algorithm> =
    listOf(Algorithm.ECDH_ES) + JsonWebEncryption.supportedHpkeAlgorithms()

internal fun hpkeKemCurve(kem: Hpke.Kem): EcCurve? = when (kem) {
    Hpke.Kem.DHKEM_P256_HKDF_SHA256 -> EcCurve.P256
    Hpke.Kem.DHKEM_P384_HKDF_SHA384 -> EcCurve.P384
    Hpke.Kem.DHKEM_P521_HKDF_SHA512 -> EcCurve.P521
    Hpke.Kem.DHKEM_X25519_HKDF_SHA256 -> EcCurve.X25519
    Hpke.Kem.DHKEM_X448_HKDF_SHA512 -> EcCurve.X448
    Hpke.Kem.ML_KEM_512,
    Hpke.Kem.ML_KEM_768,
    Hpke.Kem.ML_KEM_1024,
    Hpke.Kem.MLKEM768_P256,
    Hpke.Kem.MLKEM1024_P384,
    Hpke.Kem.MLKEM768_X25519 -> null
}

internal fun hpkeKemAlgorithm(kem: Hpke.Kem): Algorithm? = when (kem) {
    Hpke.Kem.ML_KEM_512 -> Algorithm.ML_KEM_512
    Hpke.Kem.ML_KEM_768 -> Algorithm.ML_KEM_768
    Hpke.Kem.ML_KEM_1024 -> Algorithm.ML_KEM_1024
    Hpke.Kem.MLKEM768_P256 -> Algorithm.MLKEM768_P256
    Hpke.Kem.MLKEM1024_P384 -> Algorithm.MLKEM1024_P384
    Hpke.Kem.MLKEM768_X25519 -> Algorithm.MLKEM768_X25519
    Hpke.Kem.DHKEM_P256_HKDF_SHA256,
    Hpke.Kem.DHKEM_P384_HKDF_SHA384,
    Hpke.Kem.DHKEM_P521_HKDF_SHA512,
    Hpke.Kem.DHKEM_X25519_HKDF_SHA256,
    Hpke.Kem.DHKEM_X448_HKDF_SHA512 -> null
}

/**
 * Formats an OpenID4VP response encryption `alg` (`ECDH-ES` or JOSE-HPKE) into a descriptive UI
 * label including KEM, KDF, AEAD/mode, and classical/PQ category.
 */
fun formatOpenId4VpResponseEncryptionAlgLabel(alg: Algorithm): String {
    if (alg == Algorithm.ECDH_ES) return "ECDH-ES (Key Agreement + JWE enc)"
    val joseName = alg.joseAlgorithmIdentifier ?: alg.name
    val suite = alg.hpkeCipherSuite ?: return joseName
    val kemCurve = hpkeKemCurve(suite.kem)
    val kemAlg = hpkeKemAlgorithm(suite.kem)
    val kemLabel = when {
        kemCurve != null -> kemCurve.jwkName
        kemAlg == Algorithm.ML_KEM_768 -> "ML-KEM-768"
        kemAlg == Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
        kemAlg == Algorithm.MLKEM768_P256 -> "MLKEM768-P256"
        kemAlg == Algorithm.MLKEM1024_P384 -> "MLKEM1024-P384"
        kemAlg == Algorithm.MLKEM768_X25519 -> "MLKEM768-X25519"
        else -> suite.kem.name
    }
    val kdfLabel = when (suite.kdf) {
        Hpke.Kdf.HKDF_SHA256 -> "HKDF-SHA256"
        Hpke.Kdf.HKDF_SHA384 -> "HKDF-SHA384"
        Hpke.Kdf.HKDF_SHA512 -> "HKDF-SHA512"
        Hpke.Kdf.SHAKE128 -> "SHAKE128"
        Hpke.Kdf.SHAKE256 -> "SHAKE256"
    }
    val aeadLabel = when (suite.aead) {
        Hpke.Aead.AES_128_GCM -> "A128GCM"
        Hpke.Aead.AES_256_GCM -> "A256GCM"
        Hpke.Aead.CHACHA20_POLY1305 -> "ChaCha20-Poly1305"
        Hpke.Aead.EXPORT_ONLY -> "JWE enc"
    }
    val category = when {
        kemAlg?.isHybridKem == true -> "PQ/T"
        kemAlg?.isMlKem == true -> "PQ"
        else -> "HPKE"
    }
    val mode = if (alg.isJoseHpkeIntegrated) "Integrated" else "Key Enc"
    return "$joseName — $kemLabel / $kdfLabel / $aeadLabel ($category $mode)"
}

/**
 * Generates an ephemeral response encryption [PrivateKey] compatible with [alg] (and [curve]
 * when [alg] is [Algorithm.ECDH_ES]).
 */
suspend fun createOpenId4VpEncryptionPrivateKey(
    alg: Algorithm,
    curve: EcCurve = EcCurve.P256,
): PrivateKey = when {
    alg == Algorithm.ECDH_ES -> Crypto.createEcPrivateKey(curve)
    alg.isJoseHpke -> {
        val kem = alg.hpkeCipherSuite!!.kem
        val kemCurve = hpkeKemCurve(kem)
        val kemAlg = hpkeKemAlgorithm(kem)
        when {
            kemCurve != null -> Crypto.createEcPrivateKey(kemCurve)
            kemAlg?.isMlKem == true -> Crypto.createMlKemPrivateKey(kemAlg)
            kemAlg?.isHybridKem == true -> Crypto.createHybridKemPrivateKey(kemAlg)
            else -> throw IllegalArgumentException("Unsupported JOSE-HPKE KEM $kem")
        }
    }
    else -> throw IllegalArgumentException(
        "Unsupported OpenID4VP response encryption algorithm ${alg.joseAlgorithmIdentifier ?: alg.name}"
    )
}

/**
 * Returns `true` if [privateKey] has the exact key type/curve/KEM required by [spec].
 */
fun matchesOpenId4VpEncryptionKeySpec(
    privateKey: PrivateKey,
    spec: OpenId4VpResponseEncryptionKeyDraft,
): Boolean = when {
    spec.alg == Algorithm.ECDH_ES ->
        privateKey is EcPrivateKey && privateKey.curve == spec.curve
    spec.alg.isJoseHpke -> {
        val kem = spec.alg.hpkeCipherSuite!!.kem
        val kemCurve = hpkeKemCurve(kem)
        val kemAlg = hpkeKemAlgorithm(kem)
        when {
            kemCurve != null -> privateKey is EcPrivateKey && privateKey.curve == kemCurve
            kemAlg?.isMlKem == true ->
                privateKey is MlKemPrivateKey && privateKey.algorithm == kemAlg
            kemAlg?.isHybridKem == true ->
                privateKey is HybridKemPrivateKey && privateKey.algorithm == kemAlg
            else -> false
        }
    }
    else -> false
}

/**
 * Returns `true` if [keys] is non-empty and every entry uses JOSE-HPKE Integrated Encryption
 * (for which OpenID4VP 1.1 Section 5.1 omits `encrypted_response_enc_values_supported`).
 */
fun allOpenId4VpKeysAreHpkeIntegrated(keys: List<OpenId4VpResponseEncryptionKeyDraft>): Boolean =
    keys.isNotEmpty() && keys.all { it.alg.isJoseHpkeIntegrated }

/**
 * Returns `true` if any entry in [keys] uses a JOSE-HPKE algorithm.
 */
fun anyOpenId4VpKeyIsHpke(keys: List<OpenId4VpResponseEncryptionKeyDraft>): Boolean =
    keys.any { it.alg.isJoseHpke }

/**
 * Returns the default single-key response encryption list (`ECDH-ES` on `P-256` with `kid = "enc-1"`).
 */
fun defaultOpenId4VpResponseEncryptionKeys(): List<OpenId4VpResponseEncryptionKeyDraft> = listOf(
    OpenId4VpResponseEncryptionKeyDraft(
        id = "enc_key_1",
        curve = supportedOpenId4VpEncryptionCurves().first(),
        kid = "enc-1",
        alg = Algorithm.ECDH_ES,
    )
)

/**
 * Returns the JWE `enc` JOSE algorithm names supported by the current runtime.
 */
fun supportedOpenId4VpEncryptionAlgorithms(): List<String> {
    val supported = JsonWebEncryption.supportedEncAlgorithms()
        .mapNotNull { it.joseAlgorithmIdentifier }
        .distinct()
    return supported.ifEmpty { listOf("A256GCM", "A128GCM") }
}

/**
 * Returns all COSE signing algorithm identifiers supported on this platform for `mso_mdoc`.
 */
fun supportedOpenId4VpMdocCoseAlgorithms(): List<Int> =
    OpenID4VPVpFormatsSupported.defaultMsoMdocFormat().issuerAuthAlgValues.orEmpty()

/**
 * Returns all JOSE signing algorithm names supported on this platform for `dc+sd-jwt`.
 */
fun supportedOpenId4VpSdJwtJoseAlgorithms(): List<String> =
    OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat().sdJwtAlgValues.orEmpty()

/**
 * Returns the default [OpenId4VpMdocFormatDraft] advertising all platform-supported COSE signing
 * algorithms for both `issuerauth_alg_values` and `deviceauth_alg_values`.
 */
fun defaultOpenId4VpMsoMdocFormatDraft(): OpenId4VpMdocFormatDraft {
    val algs = supportedOpenId4VpMdocCoseAlgorithms()
    return OpenId4VpMdocFormatDraft(
        issuerAuthAlgValues = algs,
        deviceAuthAlgValues = algs,
    )
}

/**
 * Returns the default [OpenId4VpSdJwtFormatDraft] advertising all platform-supported JOSE signing
 * algorithms for both `sd-jwt_alg_values` and `kb-jwt_alg_values`.
 */
fun defaultOpenId4VpSdJwtFormatDraft(): OpenId4VpSdJwtFormatDraft {
    val algs = supportedOpenId4VpSdJwtJoseAlgorithms()
    return OpenId4VpSdJwtFormatDraft(
        sdJwtAlgValues = algs,
        kbJwtAlgValues = algs,
    )
}

/**
 * Formats a COSE algorithm identifier into a human-readable label (e.g. `"ES256 (-7)"`).
 */
fun formatCoseAlgorithmLabel(coseId: Int): String {
    val alg = runCatching { Algorithm.fromCoseAlgorithmIdentifier(coseId) }.getOrNull()
        ?: return "COSE ($coseId)"
    val label = when (alg) {
        Algorithm.EDDSA -> "EdDSA"
        Algorithm.ED25519 -> "Ed25519"
        Algorithm.ED448 -> "Ed448"
        Algorithm.ML_DSA_44 -> "ML-DSA-44"
        Algorithm.ML_DSA_65 -> "ML-DSA-65"
        Algorithm.ML_DSA_87 -> "ML-DSA-87"
        Algorithm.ML_DSA_44_ES256 -> "ML-DSA-44-ES256"
        Algorithm.ML_DSA_65_ES256 -> "ML-DSA-65-ES256"
        Algorithm.ML_DSA_65_ES384 -> "ML-DSA-65-ES384"
        Algorithm.ML_DSA_87_ES384 -> "ML-DSA-87-ES384"
        Algorithm.ML_DSA_44_ED25519 -> "ML-DSA-44-Ed25519"
        else -> alg.name
    }
    return "$label ($coseId)"
}

/**
 * Returns `true` if [cm] matches the out-of-the-box full-algorithm default configuration,
 * ignoring element order within unordered algorithm allowlists.
 */
fun isDefaultOpenId4VpClientMetadata(cm: OpenId4VpClientMetadataDraft): Boolean {
    val def = OpenId4VpClientMetadataDraft()
    return cm.encryptedResponseEncValues.toSet() == def.encryptedResponseEncValues.toSet() &&
        cm.autoScopeVpFormats == def.autoScopeVpFormats &&
        cm.includeMsoMdoc == def.includeMsoMdoc &&
        cm.includeMsoMdocZk == def.includeMsoMdocZk &&
        cm.includeSdJwtVc == def.includeSdJwtVc &&
        cm.msoMdoc.issuerAuthAlgValues?.toSet() == def.msoMdoc.issuerAuthAlgValues?.toSet() &&
        cm.msoMdoc.deviceAuthAlgValues?.toSet() == def.msoMdoc.deviceAuthAlgValues?.toSet() &&
        cm.msoMdocZk.issuerAuthAlgValues?.toSet() == def.msoMdocZk.issuerAuthAlgValues?.toSet() &&
        cm.msoMdocZk.deviceAuthAlgValues?.toSet() == def.msoMdocZk.deviceAuthAlgValues?.toSet() &&
        cm.sdJwtVc.sdJwtAlgValues?.toSet() == def.sdJwtVc.sdJwtAlgValues?.toSet() &&
        cm.sdJwtVc.kbJwtAlgValues?.toSet() == def.sdJwtVc.kbJwtAlgValues?.toSet() &&
        cm.otherFormats == def.otherFormats
}

/**
 * Builds the [OpenID4VPClientMetadata] embedded in Authorization Requests from [draft], scoping
 * `vp_formats_supported` to [dcqlJson] when `autoScopeVpFormats` is enabled.
 */
fun buildOpenId4VpClientMetadata(
    draft: OpenId4VpRequestDraft,
    dcqlJson: JsonObject,
    jwks: List<JsonObject>,
): OpenID4VPClientMetadata {
    val cm = draft.clientMetadata
    val mdocFmt = OpenID4VPVpFormatsSupported.MsoMdocFormat(
        issuerAuthAlgValues = cm.msoMdoc.issuerAuthAlgValues?.distinct(),
        deviceAuthAlgValues = cm.msoMdoc.deviceAuthAlgValues?.distinct(),
    )
    val mdocZkFmt = OpenID4VPVpFormatsSupported.MsoMdocFormat(
        issuerAuthAlgValues = cm.msoMdocZk.issuerAuthAlgValues?.distinct(),
        deviceAuthAlgValues = cm.msoMdocZk.deviceAuthAlgValues?.distinct(),
    )
    val sdJwtFmt = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
        sdJwtAlgValues = cm.sdJwtVc.sdJwtAlgValues?.distinct(),
        kbJwtAlgValues = cm.sdJwtVc.kbJwtAlgValues?.distinct(),
    )

    val vpFormatsSupported = if (cm.autoScopeVpFormats) {
        val credsArr = dcqlJson["credentials"] as? JsonArray
        var hasMdoc = false
        var hasMdocZk = false
        var hasSdJwt = false
        credsArr?.forEach { entry ->
            val fmtPrim = (entry as? JsonObject)?.get("format") as? JsonPrimitive
            if (fmtPrim != null && fmtPrim.isString) {
                when (fmtPrim.content) {
                    OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC -> hasMdoc = true
                    OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC_ZK -> hasMdocZk = true
                    OpenID4VPVpFormatsSupported.FORMAT_DC_SD_JWT -> hasSdJwt = true
                }
            }
        }
        if (!hasMdoc && !hasMdocZk && !hasSdJwt && cm.otherFormats.isEmpty()) {
            hasMdoc = true
            hasSdJwt = true
        }
        OpenID4VPVpFormatsSupported(
            msoMdoc = if (hasMdoc) mdocFmt else null,
            msoMdocZk = if (hasMdocZk) mdocZkFmt else null,
            sdJwtVc = if (hasSdJwt) sdJwtFmt else null,
            otherFormats = cm.otherFormats,
        )
    } else {
        require(cm.includeMsoMdoc || cm.includeMsoMdocZk || cm.includeSdJwtVc || cm.otherFormats.isNotEmpty()) {
            "client_metadata.vp_formats_supported must declare at least one format"
        }
        OpenID4VPVpFormatsSupported(
            msoMdoc = if (cm.includeMsoMdoc) mdocFmt else null,
            msoMdocZk = if (cm.includeMsoMdocZk) mdocZkFmt else null,
            sdJwtVc = if (cm.includeSdJwtVc) sdJwtFmt else null,
            otherFormats = cm.otherFormats,
        )
    }

    val allIntegratedHpke = if (jwks.isNotEmpty()) {
        OpenID4VPClientMetadata(jwks = jwks).allEncryptionKeysAreHpkeIntegrated()
    } else {
        allOpenId4VpKeysAreHpkeIntegrated(draft.responseEncryptionKeys)
    }
    val encValues = if (draft.encryptResponse && !allIntegratedHpke) {
        require(cm.encryptedResponseEncValues.isNotEmpty()) {
            "At least one JWE content encryption algorithm (enc) must be enabled in client_metadata"
        }
        cm.encryptedResponseEncValues.distinct()
    } else {
        null
    }

    return OpenID4VPClientMetadata(
        vpFormatsSupported = vpFormatsSupported,
        jwks = if (draft.encryptResponse) jwks else emptyList(),
        encryptedResponseEncValuesSupported = encValues,
    )
}

/**
 * Computes the `x509_hash:<base64url(sha256(der))>` OpenID4VP Client Identifier for [leafCert].
 */
suspend fun computeX509HashClientId(leafCert: X509Cert): String =
    "x509_hash:" + Crypto.digest(Algorithm.SHA256, leafCert.encoded).toBase64Url()

/**
 * Resolves the OpenID4VP `client_id` and any SAN/host mismatch warnings for a certificate chain.
 */
suspend fun resolveOpenId4VpClientId(
    certChain: X509CertChain?,
    prefix: OpenId4VpClientIdPrefix,
    customDnsName: String = "",
    expectedHost: String? = null,
): OpenId4VpClientIdResolution {
    val leaf = certChain?.certificates?.firstOrNull()
        ?: return OpenId4VpClientIdResolution(
            clientId = null,
            error = "Selected signer has no X.509 certificate.",
        )

    return when (prefix) {
        OpenId4VpClientIdPrefix.X509_HASH -> {
            OpenId4VpClientIdResolution(clientId = computeX509HashClientId(leaf))
        }
        OpenId4VpClientIdPrefix.X509_SAN_DNS -> {
            val sanNames = leaf.subjectAlternativeNameDnsNames
            if (sanNames.isEmpty()) {
                return OpenId4VpClientIdResolution(
                    clientId = null,
                    error = "Certificate has no dNSName SAN extension. Switch prefix to x509_hash: or generate a key with dNSName SAN.",
                )
            }
            val overrideDns = customDnsName.trim()
            val chosenDns = when {
                overrideDns.isNotEmpty() -> overrideDns
                expectedHost != null -> sanNames.find { matchesSanPattern(expectedHost, it) } ?: sanNames.first()
                else -> sanNames.first()
            }
            val clientId = "x509_san_dns:$chosenDns"
            val warning = when {
                overrideDns.isNotEmpty() && overrideDns !in sanNames ->
                    "Custom DNS '$overrideDns' is not in certificate SANs (${sanNames.joinToString(", ")}); wallets will reject this client_id."
                expectedHost != null && !matchesSanPattern(expectedHost, chosenDns) ->
                    "response_uri host '$expectedHost' does not match SAN '$chosenDns'. OpenID4VP wallets require host/SAN equality for x509_san_dns:; consider x509_hash: for localhost/dev."
                else -> null
            }
            OpenId4VpClientIdResolution(clientId = clientId, warning = warning)
        }
    }
}

private fun matchesSanPattern(host: String, pattern: String): Boolean {
    val h = host.lowercase()
    val p = pattern.lowercase()
    if (h == p) return true
    if (p.startsWith("*.")) {
        val suffix = p.drop(1)
        if (h.endsWith(suffix)) {
            val prefixLabel = h.removeSuffix(suffix)
            return prefixLabel.isNotEmpty() && '.' !in prefixLabel
        }
    }
    return false
}

/**
 * Serializes a [ZkSystemSpec] into the DCQL `meta.zk_system_type` JSON format.
 */
fun zkSystemSpecToJson(spec: ZkSystemSpec): JsonObject = buildJsonObject {
    put("system", spec.system)
    put("id", spec.id)
    for ((key, value) in spec.params) {
        put(key, value.toJson())
    }
}

/**
 * Converts [draft] into a validated typed [DcqlQuery].
 */
fun draftToDcqlQuery(
    draft: OpenId4VpRequestDraft,
    zkSystemSpecs: List<ZkSystemSpec> = defaultVerifierZkSystemRepository().getAllZkSystemSpecs(),
): DcqlQuery {
    val rawOverride = draft.rawDcqlOverride?.trim()
    if (!rawOverride.isNullOrEmpty()) {
        require(rawOverride.length <= MAX_OPENID4VP_IMPORT_CHARS) {
            "Raw DCQL JSON exceeds $MAX_OPENID4VP_IMPORT_CHARS characters"
        }
        validateJsonNestingDepth(rawOverride, MAX_OPENID4VP_JSON_NESTING_DEPTH)
        val parsedElem = Json.parseToJsonElement(rawOverride)
        val jsonObj = parsedElem as? JsonObject
            ?: throw IllegalArgumentException("Raw DCQL must be a JSON object")
        return DcqlQuery.fromJson(jsonObj)
    }

    require(draft.credentials.isNotEmpty()) {
        "At least one DCQL credential query is required"
    }
    val specsById = zkSystemSpecs.associateBy { it.id }

    val dcqlJson = buildJsonObject {
        putJsonArray("credentials") {
            draft.credentials.forEach { cred ->
                require(cred.id.isNotBlank()) { "Credential query id must not be blank" }
                addJsonObject {
                    put("id", cred.id.trim())
                    put("format", cred.format.wireValue)
                    if (!cred.keyBindingRequired) {
                        put("require_cryptographic_holder_binding", false)
                    }
                    if (cred.multiple) {
                        put("multiple", true)
                    }
                    putJsonObject("meta") {
                        when (cred.format) {
                            OpenId4VpCredentialFormat.MSO_MDOC -> {
                                val docType = cred.docType.trim()
                                require(docType.isNotEmpty()) {
                                    "Credential '${cred.id}' requires a docType"
                                }
                                put("doctype_value", docType)
                            }
                            OpenId4VpCredentialFormat.MSO_MDOC_ZK -> {
                                val docType = cred.docType.trim()
                                require(docType.isNotEmpty()) {
                                    "Credential '${cred.id}' requires a docType"
                                }
                                put("doctype_value", docType)
                                val selectedSpecs = cred.zkSystemSpecIds
                                    .mapNotNull { specsById[it] }
                                    .ifEmpty { zkSystemSpecs }
                                if (selectedSpecs.isNotEmpty()) {
                                    putJsonArray("zk_system_type") {
                                        selectedSpecs.forEach { spec -> add(zkSystemSpecToJson(spec)) }
                                    }
                                }
                            }
                            OpenId4VpCredentialFormat.DC_SD_JWT -> {
                                val vcts = cred.vctValues.map { it.trim() }.filter { it.isNotEmpty() }
                                require(vcts.isNotEmpty()) {
                                    "Credential '${cred.id}' requires at least one VCT value"
                                }
                                putJsonArray("vct_values") {
                                    vcts.forEach { add(it) }
                                }
                            }
                        }
                    }
                    if (cred.trustedAuthorityAkis.isNotEmpty()) {
                        val validatedAkis = cred.trustedAuthorityAkis
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .map { validateBase64UrlAki(it) }
                            .distinct()
                        require(validatedAkis.size <= MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS) {
                            "Credential '${cred.id}' exceeds $MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS trusted_authorities entries"
                        }
                        if (validatedAkis.isNotEmpty()) {
                            putJsonArray("trusted_authorities") {
                                addJsonObject {
                                    put("type", "aki")
                                    putJsonArray("values") {
                                        validatedAkis.forEach { add(it) }
                                    }
                                }
                            }
                        }
                    }
                    if (cred.claims.isNotEmpty()) {
                        val isMdocCred = cred.format != OpenId4VpCredentialFormat.DC_SD_JWT
                        putJsonArray("claims") {
                            cred.claims.forEachIndexed { idx, claim ->
                                addJsonObject {
                                    if (cred.claimSets.isNotEmpty() || claim.id.isNotBlank()) {
                                        put("id", effectiveOpenId4VpClaimId(claim, idx, isMdoc = isMdocCred))
                                    }
                                    putJsonArray("path") {
                                        claim.path.forEach { seg -> add(seg) }
                                    }
                                    if (claim.values.isNotEmpty()) {
                                        require(claim.values.size <= MAX_OPENID4VP_CLAIM_FILTER_VALUES) {
                                            "Claim '${claim.id.ifBlank { idx.toString() }}' exceeds $MAX_OPENID4VP_CLAIM_FILTER_VALUES filter values"
                                        }
                                        claim.values.forEach { v ->
                                            require(v !is JsonNull) { "Claim 'values' cannot contain null" }
                                            if (!v.isString && v.booleanOrNull == null) {
                                                val num = v.doubleOrNull
                                                require(num != null && num.isFinite()) {
                                                    "Invalid numeric entry in claim 'values'"
                                                }
                                            }
                                        }
                                        put("values", JsonArray(claim.values))
                                    }
                                    if (isMdocCred && claim.intentToRetain) {
                                        put("intent_to_retain", true)
                                    }
                                }
                            }
                        }
                    }
                    if (cred.claimSets.isNotEmpty()) {
                        putJsonArray("claim_sets") {
                            cred.claimSets.forEach { setIds ->
                                add(JsonArray(setIds.map { JsonPrimitive(it) }))
                            }
                        }
                    }
                }
            }
        }
        if (draft.credentialSets.isNotEmpty()) {
            putJsonArray("credential_sets") {
                draft.credentialSets.forEach { setDraft ->
                    addJsonObject {
                        put("required", setDraft.required)
                        putJsonArray("options") {
                            setDraft.options.forEach { option ->
                                add(JsonArray(option.map { JsonPrimitive(it) }))
                            }
                        }
                    }
                }
            }
        }
    }
    return DcqlQuery.fromJson(dcqlJson)
}

/**
 * Converts a parsed [DcqlQuery] and optional raw `transaction_data` JSON strings into an
 * [OpenId4VpRequestDraft].
 */
fun dcqlQueryToDraft(
    dcqlQuery: DcqlQuery,
    transactionDataJsons: List<String> = emptyList(),
    defaultKeyRef: String? = null,
): OpenId4VpRequestDraft {
    val credDrafts = dcqlQuery.credentialQueries.map { q ->
        val fmt = when (q.format) {
            OpenId4VpCredentialFormat.MSO_MDOC.wireValue -> OpenId4VpCredentialFormat.MSO_MDOC
            OpenId4VpCredentialFormat.MSO_MDOC_ZK.wireValue -> OpenId4VpCredentialFormat.MSO_MDOC_ZK
            OpenId4VpCredentialFormat.DC_SD_JWT.wireValue -> OpenId4VpCredentialFormat.DC_SD_JWT
            else -> throw IllegalArgumentException("Unsupported DCQL format '${q.format}' for query '${q.id}'")
        }
        val isMdocQuery = fmt != OpenId4VpCredentialFormat.DC_SD_JWT
        val usedClaimIds = q.claims.mapNotNull { it.id?.trim()?.takeIf { id -> id.isNotEmpty() } }.toMutableSet()
        val claims = q.claims.mapIndexed { idx, claim ->
            val pathSegments = when (claim) {
                is MdocRequestedClaim -> listOf(claim.namespaceName, claim.dataElementName)
                is JsonRequestedClaim -> claim.claimPath.mapNotNull { elem ->
                    (elem as? JsonPrimitive)?.content
                }
            }
            val explicitId = claim.id?.trim()?.takeIf { it.isNotEmpty() }
            val resolvedId = if (explicitId != null) {
                explicitId
            } else {
                val base = defaultOpenId4VpClaimId(pathSegments, isMdoc = isMdocQuery, index = idx)
                var candidate = base
                var suffix = 2
                while (candidate in usedClaimIds) {
                    candidate = "${base}_$suffix"
                    suffix++
                }
                usedClaimIds += candidate
                candidate
            }
            val claimValues = claim.values
                ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p !is JsonNull } }
                ?: emptyList()
            when (claim) {
                is MdocRequestedClaim -> OpenId4VpClaimDraft(
                    id = resolvedId,
                    path = pathSegments,
                    intentToRetain = claim.intentToRetain,
                    values = claimValues,
                )
                is JsonRequestedClaim -> OpenId4VpClaimDraft(
                    id = resolvedId,
                    path = pathSegments,
                    intentToRetain = false,
                    values = claimValues,
                )
            }
        }
        val zkSpecIds = (q.meta["zk_system_type"] as? JsonArray)?.mapNotNull { elem ->
            (elem as? JsonObject)?.get("id")?.jsonPrimitive?.content
        } ?: emptyList()
        val akiValues = q.issuerIdentifiers.map { it.toBase64Url() }

        OpenId4VpCredentialQueryDraft(
            id = q.id,
            format = fmt,
            docType = q.mdocDocType ?: "",
            vctValues = q.vctValues ?: emptyList(),
            keyBindingRequired = q.keyBindingRequired,
            multiple = q.multiple,
            zkSystemSpecIds = zkSpecIds,
            claims = claims,
            claimSets = q.claimSets.map { it.claimIdentifiers },
            trustedAuthorityAkis = akiValues,
        )
    }

    val setDrafts = dcqlQuery.credentialSetQueries.mapIndexed { idx, setQuery ->
        OpenId4VpCredentialSetDraft(
            id = "set_$idx",
            options = setQuery.options.map { it.credentialIds },
            required = setQuery.required,
        )
    }

    val txDrafts = transactionDataJsons.mapIndexed { idx, rawJson ->
        val parsed = runCatching { Json.parseToJsonElement(rawJson).jsonObject }.getOrNull()
        val type = parsed?.get("type")?.jsonPrimitive?.content ?: "custom"
        val credIds = parsed?.get("credential_ids")?.jsonArray?.mapNotNull {
            (it as? JsonPrimitive)?.content
        } ?: emptyList()
        OpenId4VpTransactionDataDraft(
            id = newUiId("tx_$idx"),
            type = type,
            credentialIds = credIds,
            jsonPayload = rawJson,
        )
    }

    val signers = if (defaultKeyRef != null) {
        listOf(
            OpenId4VpSigningEntry(
                id = newUiId("signer"),
                keyRef = defaultKeyRef,
                clientIdPrefix = OpenId4VpClientIdPrefix.X509_SAN_DNS,
            )
        )
    } else {
        emptyList()
    }

    return OpenId4VpRequestDraft(
        credentials = credDrafts,
        credentialSets = setDrafts,
        transactionData = txDrafts,
        signers = signers,
    )
}

/**
 * Converts a [SingleDocumentCannedRequest] into an [OpenId4VpRequestDraft] using core SDK `toDcql()`.
 */
fun singleDocCannedToOpenId4VpDraft(
    canned: SingleDocumentCannedRequest,
    preferSdJwt: Boolean = false,
    defaultKeyRef: String? = null,
    zkSystemSpecs: List<ZkSystemSpec> = defaultVerifierZkSystemRepository().getAllZkSystemSpecs(),
): OpenId4VpRequestDraft {
    val dcqlJson = when {
        preferSdJwt && canned.jsonRequest != null -> canned.jsonRequest!!.toDcql()
        canned.mdocRequest != null -> canned.mdocRequest!!.toDcql(zkSystemSpecs)
        canned.jsonRequest != null -> canned.jsonRequest!!.toDcql()
        else -> throw IllegalArgumentException("Canned request '${canned.id}' has neither mdoc nor JSON request")
    }
    val dcql = DcqlQuery.fromJson(dcqlJson)
    val primaryCredId = dcql.credentialQueries.firstOrNull()?.id ?: "cred1"
    val txJsons = canned.transactionData.mapNotNull { cannedTx ->
        runCatching { cannedTx.getSerializedJson(listOf(primaryCredId)) }.getOrNull()
    }
    return dcqlQueryToDraft(
        dcqlQuery = dcql,
        transactionDataJsons = txJsons,
        defaultKeyRef = defaultKeyRef,
    )
}

/**
 * Converts a [MultiDocumentCannedRequest] into an [OpenId4VpRequestDraft].
 */
fun multiDocCannedToOpenId4VpDraft(
    canned: MultiDocumentCannedRequest,
    defaultKeyRef: String? = null,
): OpenId4VpRequestDraft {
    val dcql = DcqlQuery.fromJsonString(canned.dcqlString)
    val txJsons = canned.transactionData?.takeIf { it.isNotBlank() }?.let { raw ->
        val arr = Json.parseToJsonElement(raw).jsonArray
        arr.map { Json.encodeToString(JsonObject.serializer(), it.jsonObject) }
    } ?: emptyList()
    return dcqlQueryToDraft(
        dcqlQuery = dcql,
        transactionDataJsons = txJsons,
        defaultKeyRef = defaultKeyRef,
    )
}

/**
 * Serializes a [PaymentTransaction.Payload] as OpenID4VP `transaction_data` JSON.
 */
fun buildPaymentTransactionDataDraft(
    payeeName: String,
    currency: String,
    amount: Double,
    credentialIds: List<String>,
): OpenId4VpTransactionDataDraft {
    val json = PaymentTransaction.serializeOpenId4VpRequest(
        payload = PaymentTransaction.Payload(
            transactionId = newUiId("txid"),
            currency = currency.trim().ifEmpty { "USD" },
            amount = amount,
            payee = PaymentTransaction.Payee(
                name = payeeName.trim().ifEmpty { "Multipaz Demo Store" },
                id = "merchant-demo",
            ),
        ),
        credentialIds = credentialIds,
        hashAlgorithms = listOf(Algorithm.SHA256),
    )
    return OpenId4VpTransactionDataDraft(
        id = newUiId("tx_pay"),
        type = PaymentTransaction.identifier,
        credentialIds = credentialIds,
        jsonPayload = json,
    )
}

/**
 * Serializes a [PingTransaction.Payload] as OpenID4VP `transaction_data` JSON.
 */
fun buildPingTransactionDataDraft(
    text: String,
    blobHex: String,
    credentialIds: List<String>,
): OpenId4VpTransactionDataDraft {
    val cleanHex = blobHex.trim()
    val blob = if (cleanHex.isNotEmpty()) cleanHex.fromHex() else null
    val json = PingTransaction.serializeOpenId4VpRequest(
        payload = PingTransaction.Payload(
            string = text.takeIf { it.isNotEmpty() },
            blob = blob,
        ),
        credentialIds = credentialIds,
        hashAlgorithms = listOf(Algorithm.SHA256),
    )
    return OpenId4VpTransactionDataDraft(
        id = newUiId("tx_ping"),
        type = PingTransaction.identifier,
        credentialIds = credentialIds,
        jsonPayload = json,
    )
}

/**
 * Serializes a [TextAcceptanceTransaction.Payload] as OpenID4VP `transaction_data` JSON.
 */
fun buildTextAcceptanceTransactionDataDraft(
    summary: String,
    text: String,
    credentialIds: List<String>,
): OpenId4VpTransactionDataDraft {
    val json = TextAcceptanceTransaction.serializeOpenId4VpRequest(
        payload = TextAcceptanceTransaction.Payload(
            summary = summary,
            text = text,
        ),
        credentialIds = credentialIds,
        hashAlgorithms = listOf(Algorithm.SHA256),
    )
    return OpenId4VpTransactionDataDraft(
        id = newUiId("tx_text_acceptance"),
        type = TextAcceptanceTransaction.identifier,
        credentialIds = credentialIds,
        jsonPayload = json,
    )
}

/**
 * Builds an OpenID4VP [AuthorizationRequest] using typed Multipaz builders, embedding all configured
 * [responseEncryptionKeys] into `client_metadata.jwks` and enforcing configured
 * [OpenID4VPClientMetadata] constraints.
 */
suspend fun buildOpenId4VpAuthorizationRequest(
    draft: OpenId4VpRequestDraft,
    dcqlQuery: DcqlQuery,
    nonce: String,
    state: String?,
    origin: String,
    responseUri: String?,
    responseEncryptionKeys: List<OpenId4VpResponseEncryptionKeyMaterial> = emptyList(),
    signerIdentities: List<VerifierIdentity>,
    creationTime: Instant = Clock.System.now(),
): AuthorizationRequest {
    val responseMode = when (draft.transportMode) {
        OpenId4VpTransportMode.W3C_DC_API -> {
            if (draft.encryptResponse) {
                AuthorizationRequest.ResponseMode.DC_API_JWT
            } else {
                AuthorizationRequest.ResponseMode.DC_API
            }
        }
        OpenId4VpTransportMode.URI_SCHEME -> {
            if (draft.encryptResponse) {
                AuthorizationRequest.ResponseMode.DIRECT_POST_JWT
            } else {
                AuthorizationRequest.ResponseMode.DIRECT_POST
            }
        }
    }

    val dcqlJson = dcqlQuery.toJson()
    val jwks: List<JsonObject>
    val primaryEncKey: OpenId4VpResponseEncryptionKeyMaterial?
    if (draft.encryptResponse) {
        require(responseEncryptionKeys.isNotEmpty()) {
            "At least one response encryption key is required when JWE encryption is enabled"
        }
        require(responseEncryptionKeys.size <= MAX_OPENID4VP_ENCRYPTION_KEYS) {
            "At most $MAX_OPENID4VP_ENCRYPTION_KEYS response encryption keys are supported"
        }
        val seenKids = mutableSetOf<String>()
        jwks = responseEncryptionKeys.map { keyMat ->
            val cleanKid = keyMat.kid?.trim()?.takeIf { it.isNotEmpty() }
            if (cleanKid != null) {
                require(seenKids.add(cleanKid)) {
                    "Duplicate response encryption key id '$cleanKid'"
                }
            }
            val algId = keyMat.alg.joseAlgorithmIdentifier
                ?: throw IllegalArgumentException("Encryption algorithm ${keyMat.alg} has no JOSE identifier")
            OpenID4VPClientMetadata.createEncryptionJwk(
                publicKey = keyMat.publicKey,
                kid = cleanKid,
                alg = algId,
            )
        }
        primaryEncKey = responseEncryptionKeys.first()
    } else {
        jwks = emptyList()
        primaryEncKey = null
    }

    val clientMetadata = buildOpenId4VpClientMetadata(
        draft = draft,
        dcqlJson = dcqlJson,
        jwks = jwks,
    )

    val effectiveAuthMode = if (draft.transportMode == OpenId4VpTransportMode.URI_SCHEME) {
        OpenId4VpRequestAuthMode.SIGNED
    } else {
        draft.authMode
    }

    return buildAuthorizationRequest(
        responseMode = responseMode,
        nonce = nonce,
        dcqlQuery = dcqlQuery,
    ) {
        this.creationTime = creationTime
        this.clientMetadata = clientMetadata
        if (responseMode.isDirectPost) {
            this.responseUri = responseUri
            this.state = state
        }
        if (primaryEncKey != null) {
            this.responseEncryptionKey = primaryEncKey.publicKey
            this.responseEncryptionKeyId = primaryEncKey.kid?.trim()?.takeIf { it.isNotEmpty() }
            this.responseEncryptionAlg = primaryEncKey.alg
        }
        if (effectiveAuthMode != OpenId4VpRequestAuthMode.UNSIGNED) {
            require(signerIdentities.isNotEmpty()) {
                "At least one signing key is required for signed requests"
            }
            val effectiveIdentities = if (effectiveAuthMode == OpenId4VpRequestAuthMode.SIGNED) {
                listOf(signerIdentities.first())
            } else {
                signerIdentities
            }
            addVerifierIdentities(effectiveIdentities)
            if (responseMode.isDcApi) {
                val customOrigins = draft.expectedOrigins
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .distinct()
                require(customOrigins.size <= MAX_OPENID4VP_EXPECTED_ORIGINS) {
                    "At most $MAX_OPENID4VP_EXPECTED_ORIGINS expected_origins entries are supported"
                }
                expectedOrigins = customOrigins.ifEmpty { listOf(origin) }
            }
            expiresIn = if (draft.includeExpiration) {
                draft.expiresInSeconds.coerceIn(30, 86_400).seconds
            } else {
                null
            }
            audience = draft.audience.trim().ifBlank { null }
        }
        require(draft.additionalClaims.size <= MAX_OPENID4VP_ADDITIONAL_CLAIMS) {
            "At most $MAX_OPENID4VP_ADDITIONAL_CLAIMS custom Request Object claims are supported"
        }
        draft.additionalClaims.forEach { (claimName, claimValue) ->
            val cleanName = claimName.trim()
            require(cleanName.isNotEmpty()) { "Custom Request Object claim name must not be blank" }
            require(cleanName !in OPENID4VP_STANDARD_CLAIM_NAMES) {
                "Standard OpenID4VP claim '$cleanName' cannot be added via additionalClaims"
            }
            putAdditionalClaim(cleanName, claimValue)
        }
        draft.transactionData.forEach { tx ->
            addTransactionData(tx.jsonPayload)
        }
    }
}

/**
 * Convenience single-key overload for [buildOpenId4VpAuthorizationRequest].
 */
suspend fun buildOpenId4VpAuthorizationRequest(
    draft: OpenId4VpRequestDraft,
    dcqlQuery: DcqlQuery,
    nonce: String,
    state: String?,
    origin: String,
    responseUri: String?,
    responseEncryptionPublicKey: PublicKey?,
    responseEncryptionKeyId: String?,
    signerIdentities: List<VerifierIdentity>,
    creationTime: Instant = Clock.System.now(),
    responseEncryptionAlg: Algorithm = Algorithm.ECDH_ES,
): AuthorizationRequest = buildOpenId4VpAuthorizationRequest(
    draft = draft,
    dcqlQuery = dcqlQuery,
    nonce = nonce,
    state = state,
    origin = origin,
    responseUri = responseUri,
    responseEncryptionKeys = listOfNotNull(
        responseEncryptionPublicKey?.let { pub ->
            OpenId4VpResponseEncryptionKeyMaterial(
                publicKey = pub,
                kid = responseEncryptionKeyId,
                alg = responseEncryptionAlg,
            )
        }
    ),
    signerIdentities = signerIdentities,
    creationTime = creationTime,
)

/**
 * Encodes a self-contained by-value OpenID4VP launch URI (`<scheme>://?client_id=...&request=...`)
 * for interop testing.
 */
fun buildByValueOpenId4VpUri(
    authorizationRequest: AuthorizationRequest,
    scheme: String = "openid4vp",
): String {
    val cleanScheme = validateOpenId4VpScheme(scheme)
        ?: throw IllegalArgumentException("Invalid or disallowed custom URI scheme '$scheme'")
    val clientId = authorizationRequest.clientId?.takeIf { it.isNotBlank() }
        ?: throw IllegalArgumentException("client_id is required to build a by-value OpenID4VP URI")
    val requestJwt = authorizationRequest.requestJwt?.takeIf { it.isNotBlank() }
        ?: throw IllegalArgumentException("A signed compact JWS Request Object is required for request= by value")
    return "$cleanScheme://?client_id=${encodeUriComponent(clientId)}&request=${encodeUriComponent(requestJwt)}"
}

private fun encodeUriComponent(value: String): String =
    js("encodeURIComponent")(value) as String

/**
 * Strictly parses an `application/x-www-form-urlencoded` body from the Manual Response Verifier,
 * rejecting empty/malformed percent escapes and duplicate parameter keys rather than silently overwriting.
 */
internal fun parseManualDirectPostFormParams(rawBody: String): Map<String, String> {
    val trimmed = rawBody.trim()
    require(trimmed.isNotEmpty()) { "Manual form body must not be empty" }
    require(trimmed.length <= 2 * 1024 * 1024) { "Manual form body exceeds 2 MiB limit" }
    val result = LinkedHashMap<String, String>()
    val pairs = trimmed.split('&')
    require(pairs.size <= 32) { "Too many form parameters in manual response" }
    for (segment in pairs) {
        require(segment.isNotEmpty()) { "Empty segment in form-urlencoded response" }
        val eq = segment.indexOf('=')
        require(eq > 0) { "Malformed form segment '$segment': expected key=value" }
        val key = decodeFormComponentStrict(segment.substring(0, eq), "key")
        val value = decodeFormComponentStrict(segment.substring(eq + 1), "parameter '$key'")
        require(!result.containsKey(key)) { "Duplicate form parameter '$key'" }
        result[key] = value
    }
    return result
}

private fun decodeFormComponentStrict(raw: String, label: String): String {
    var i = 0
    while (i < raw.length) {
        if (raw[i] == '%') {
            require(i + 2 < raw.length && isHexChar(raw[i + 1]) && isHexChar(raw[i + 2])) {
                "Invalid percent-encoding in $label"
            }
            i += 3
        } else {
            i++
        }
    }
    val plusDecoded = raw.replace('+', ' ')
    return js("decodeURIComponent")(plusDecoded) as String
}

private fun isHexChar(c: Char): Boolean =
    (c in '0'..'9') || (c in 'a'..'f') || (c in 'A'..'F')

/**
 * Imports a DCQL JSON, Authorization Request JSON, compact JWS Request Object, or multisigned
 * JWS JSON into a workbench [OpenId4VpRequestDraft].
 */
fun importOpenId4VpInputToDraft(
    rawInput: String,
    defaultKeyRef: String? = null,
): OpenId4VpRequestDraft {
    val trimmed = rawInput.trim()
    require(trimmed.isNotEmpty()) { "Paste a DCQL query or OpenID4VP Request Object to import" }
    require(trimmed.length <= MAX_OPENID4VP_IMPORT_CHARS) {
        "Imported input exceeds maximum $MAX_OPENID4VP_IMPORT_CHARS characters"
    }

    if (COMPACT_JWS_PATTERN.matches(trimmed)) {
        val parts = trimmed.split('.')
        validateJsonNestingDepth(parts[0].fromBase64Url().decodeToString(), MAX_OPENID4VP_JSON_NESTING_DEPTH)
        validateJsonNestingDepth(parts[1].fromBase64Url().decodeToString(), MAX_OPENID4VP_JSON_NESTING_DEPTH)
        val parsedReq = AuthorizationRequest.fromJwt(trimmed)
        return authorizationRequestToDraft(parsedReq, OpenId4VpRequestAuthMode.SIGNED, defaultKeyRef)
    }

    validateJsonNestingDepth(trimmed, MAX_OPENID4VP_JSON_NESTING_DEPTH)
    val jsonElem = Json.parseToJsonElement(trimmed)
    val jsonObj = jsonElem as? JsonObject
        ?: throw IllegalArgumentException("Expected a compact JWS string or JSON object")

    return when {
        jsonObj.containsKey("payload") && jsonObj.containsKey("signatures") -> {
            (jsonObj["payload"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.let {
                validateJsonNestingDepth(it.fromBase64Url().decodeToString(), MAX_OPENID4VP_JSON_NESTING_DEPTH)
            }
            (jsonObj["signatures"] as? JsonArray).orEmpty().forEach { entry ->
                ((entry as? JsonObject)?.get("protected") as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.let { prot ->
                    validateJsonNestingDepth(prot.fromBase64Url().decodeToString(), MAX_OPENID4VP_JSON_NESTING_DEPTH)
                }
            }
            val parsedReq = AuthorizationRequest.fromMultisignedJws(jsonObj)
            authorizationRequestToDraft(parsedReq, OpenId4VpRequestAuthMode.MULTISIGNED, defaultKeyRef)
        }
        jsonObj.containsKey("dcql_query") && (jsonObj.containsKey("response_type") || jsonObj.containsKey("response_mode")) -> {
            val parsedReq = AuthorizationRequest.fromJson(jsonObj)
            authorizationRequestToDraft(parsedReq, OpenId4VpRequestAuthMode.UNSIGNED, defaultKeyRef)
        }
        jsonObj.containsKey("credentials") -> {
            val dcql = DcqlQuery.fromJson(jsonObj)
            dcqlQueryToDraft(
                dcqlQuery = dcql,
                defaultKeyRef = defaultKeyRef,
            )
        }
        else -> throw IllegalArgumentException(
            "Unrecognized input: expected DCQL JSON ('credentials'), Authorization Request JSON ('dcql_query'), or compact/multisigned JWS"
        )
    }
}

private fun authorizationRequestToDraft(
    request: AuthorizationRequest,
    authMode: OpenId4VpRequestAuthMode,
    defaultKeyRef: String?,
): OpenId4VpRequestDraft {
    val txJsons = request.transactionData.map { encodedB64 ->
        val rawBytes = encodedB64.fromBase64Url()
        val decodedJson = rawBytes.decodeToString()
        validateJsonNestingDepth(decodedJson, MAX_OPENID4VP_JSON_NESTING_DEPTH)
        decodedJson
    }
    val base = dcqlQueryToDraft(
        dcqlQuery = request.dcqlQuery,
        transactionDataJsons = txJsons,
        defaultKeyRef = defaultKeyRef,
    )
    val transport = if (request.responseMode.isDirectPost) {
        OpenId4VpTransportMode.URI_SCHEME
    } else {
        OpenId4VpTransportMode.W3C_DC_API
    }
    val encrypted = request.responseMode.isEncrypted
    val supportedCurves = supportedOpenId4VpEncryptionCurves().toSet()
    val supportedResponseAlgs = supportedOpenId4VpResponseEncryptionAlgs().toSet()
    val defaultCurve = supportedOpenId4VpEncryptionCurves().first()
    val importedEncKeys = request.clientMetadata?.jwks
        .orEmpty()
        .mapNotNull { jwk ->
            val useVal = (jwk["use"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (jwk.containsKey("use") && useVal != "enc") return@mapNotNull null
            val algVal = (jwk["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: return@mapNotNull null
            val alg = runCatching { Algorithm.fromJoseAlgorithmIdentifier(algVal) }.getOrNull()
                ?: return@mapNotNull null
            if (alg !in supportedResponseAlgs) return@mapNotNull null
            val keyOps = jwk["key_ops"] as? JsonArray
            if (keyOps != null) {
                val ops = keyOps.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                val allowedOps = when {
                    alg == Algorithm.ECDH_ES -> setOf("deriveKey", "deriveBits")
                    alg.isJoseHpkeIntegrated -> setOf(
                        "encrypt",
                        "deriveKey",
                        "deriveBits",
                        "encapsulateBits",
                        "encapsulateKey",
                    )
                    else -> setOf(
                        "wrapKey",
                        "encrypt",
                        "deriveKey",
                        "deriveBits",
                        "encapsulateKey",
                        "encapsulateBits",
                    )
                }
                if (ops.size != keyOps.size || ops.none { it in allowedOps }) {
                    return@mapNotNull null
                }
            }
            val kem = alg.hpkeCipherSuite?.kem
            val requiredCurve = kem?.let(::hpkeKemCurve)
            val requiredKemAlg = kem?.let(::hpkeKemAlgorithm)
            val curve = when {
                alg == Algorithm.ECDH_ES -> {
                    val ecPub = runCatching { EcPublicKey.fromJwk(jwk) }.getOrNull() ?: return@mapNotNull null
                    if (ecPub.curve !in supportedCurves) return@mapNotNull null
                    ecPub.curve
                }
                requiredCurve != null -> {
                    val ecPub = runCatching { EcPublicKey.fromJwk(jwk) }.getOrNull() ?: return@mapNotNull null
                    if (ecPub.curve != requiredCurve) return@mapNotNull null
                    if (ecPub.curve in supportedCurves) ecPub.curve else defaultCurve
                }
                requiredKemAlg?.isMlKem == true -> {
                    val mlPub = runCatching { MlKemPublicKey.fromJwk(jwk) }.getOrNull() ?: return@mapNotNull null
                    if (mlPub.algorithm != requiredKemAlg) return@mapNotNull null
                    defaultCurve
                }
                requiredKemAlg?.isHybridKem == true -> {
                    val hybPub = runCatching { HybridKemPublicKey.fromJwk(jwk) }.getOrNull() ?: return@mapNotNull null
                    if (hybPub.algorithm != requiredKemAlg) return@mapNotNull null
                    defaultCurve
                }
                else -> return@mapNotNull null
            }
            val kidVal = (jwk["kid"] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }?.content.orEmpty()
            Triple(alg, curve, kidVal)
        }
        .take(MAX_OPENID4VP_ENCRYPTION_KEYS)
        .mapIndexed { idx, (alg, curve, kid) ->
            OpenId4VpResponseEncryptionKeyDraft(
                id = "enc_key_${idx + 1}",
                curve = curve,
                kid = kid,
                alg = alg,
            )
        }
        .ifEmpty { defaultOpenId4VpResponseEncryptionKeys() }

    val supportedEncs = supportedOpenId4VpEncryptionAlgorithms()
    val importedEncs = request.clientMetadata?.encryptedResponseEncValuesSupported
        ?.filter { it in supportedEncs }
        ?.distinct()
        ?.takeIf { it.isNotEmpty() }
        ?: supportedEncs

    val vp = request.clientMetadata?.vpFormatsSupported
    val clientMetaDraft = if (vp != null) {
        val mdocDraft = vp.msoMdoc?.let {
            OpenId4VpMdocFormatDraft(
                issuerAuthAlgValues = it.issuerAuthAlgValues?.distinct(),
                deviceAuthAlgValues = it.deviceAuthAlgValues?.distinct(),
            )
        } ?: defaultOpenId4VpMsoMdocFormatDraft()
        val zkDraft = vp.msoMdocZk?.let {
            OpenId4VpMdocFormatDraft(
                issuerAuthAlgValues = it.issuerAuthAlgValues?.distinct(),
                deviceAuthAlgValues = it.deviceAuthAlgValues?.distinct(),
            )
        } ?: OpenId4VpMdocFormatDraft(issuerAuthAlgValues = null, deviceAuthAlgValues = null)
        val sdJwtDraft = vp.sdJwtVc?.let {
            OpenId4VpSdJwtFormatDraft(
                sdJwtAlgValues = it.sdJwtAlgValues?.distinct(),
                kbJwtAlgValues = it.kbJwtAlgValues?.distinct(),
            )
        } ?: defaultOpenId4VpSdJwtFormatDraft()
        val matchesAutoDefault = vp == OpenID4VPVpFormatsSupported.defaultFor(request.dcqlQuery.toJson())
        OpenId4VpClientMetadataDraft(
            encryptedResponseEncValues = importedEncs,
            autoScopeVpFormats = matchesAutoDefault,
            includeMsoMdoc = vp.msoMdoc != null,
            includeMsoMdocZk = vp.msoMdocZk != null,
            includeSdJwtVc = vp.sdJwtVc != null,
            msoMdoc = mdocDraft,
            msoMdocZk = zkDraft,
            sdJwtVc = sdJwtDraft,
            otherFormats = vp.otherFormats,
        )
    } else {
        OpenId4VpClientMetadataDraft(encryptedResponseEncValues = importedEncs)
    }

    val resolvedIncludeExp = if (authMode != OpenId4VpRequestAuthMode.UNSIGNED) {
        request.expiresAt != null
    } else {
        base.includeExpiration
    }
    val resolvedExpiresInSec = if (
        authMode != OpenId4VpRequestAuthMode.UNSIGNED &&
        request.expiresAt != null &&
        request.issuedAt != null
    ) {
        (request.expiresAt!! - request.issuedAt!!).inWholeSeconds.toInt().coerceIn(30, 86_400)
    } else {
        base.expiresInSeconds
    }
    val resolvedAudience = if (authMode != OpenId4VpRequestAuthMode.UNSIGNED) {
        request.audience?.firstOrNull().orEmpty()
    } else {
        base.audience
    }

    return base.copy(
        transportMode = transport,
        authMode = authMode,
        encryptResponse = encrypted,
        responseEncryptionKeys = importedEncKeys,
        clientMetadata = clientMetaDraft,
        includeExpiration = resolvedIncludeExp,
        expiresInSeconds = resolvedExpiresInSec,
        audience = resolvedAudience,
        expectedOrigins = request.expectedOrigins.orEmpty(),
        additionalClaims = request.additionalClaims,
    )
}

/**
 * Resolves a signer [OpenId4VpSigningEntry] to its key material without consuming single-use
 * built-in pool keys when [previewOnly] is `true`.
 */
suspend fun resolveOpenId4VpSigningIdentity(
    entry: OpenId4VpSigningEntry,
    expectedHost: String?,
    previewPlaceholderKey: AsymmetricKey.X509Certified?,
    importedKeys: List<ImportedReaderKey>,
    ephemeralKeys: List<EphemeralReaderKey>,
    poolStatuses: List<BuiltInPoolStatus>,
    getBuiltInKey: suspend (profileId: String) -> Pair<AsymmetricKey.X509Certified, CertifiedKey>?,
    previewOnly: Boolean,
): OpenId4VpResolvedSigner {
    var pendingConsume: Pair<String, CertifiedKey>? = null
    val rawKey: AsymmetricKey.X509Certified? = when {
        entry.keyRef.startsWith(PREFIX_BUILTIN) -> {
            val profileId = entry.keyRef.removePrefix(PREFIX_BUILTIN)
            val status = poolStatuses.find { it.profileId == profileId }
            if (previewOnly) {
                getBuiltInKey(profileId)?.first ?: previewPlaceholderKey
            } else {
                if (status != null && status.cachedKeyCount == 0 && previewPlaceholderKey == null) {
                    null
                } else {
                    val pair = getBuiltInKey(profileId)
                    if (pair != null) {
                        pendingConsume = profileId to pair.second
                        pair.first
                    } else {
                        null
                    }
                }
            }
        }
        entry.keyRef.startsWith(PREFIX_IMPORTED) -> {
            val id = entry.keyRef.removePrefix(PREFIX_IMPORTED)
            val imp = importedKeys.find { it.id == id }
            imp?.let {
                AsymmetricKey.X509CertifiedExplicit(
                    certChain = it.certChain,
                    privateKey = it.privateKey,
                )
            }
        }
        entry.keyRef.startsWith(PREFIX_AUTO) -> {
            val id = entry.keyRef.removePrefix(PREFIX_AUTO)
            val ek = ephemeralKeys.find { it.id == id }
            ek?.let {
                AsymmetricKey.X509CertifiedExplicit(
                    certChain = it.certChain,
                    privateKey = it.privateKey,
                    algorithm = it.algorithm,
                )
            }
        }
        else -> null
    }
    if (rawKey == null) {
        return OpenId4VpResolvedSigner(
            identity = null,
            resolution = OpenId4VpClientIdResolution(
                clientId = null,
                error = "Selected signer '${entry.keyRef}' is unavailable or depleted.",
            ),
        )
    }

    val resolution = resolveOpenId4VpClientId(
        certChain = rawKey.certChain,
        prefix = entry.clientIdPrefix,
        customDnsName = entry.customDnsName,
        expectedHost = expectedHost,
    )
    if (resolution.clientId == null) {
        return OpenId4VpResolvedSigner(identity = null, resolution = resolution)
    }
    return OpenId4VpResolvedSigner(
        identity = VerifierIdentity(key = rawKey, clientId = resolution.clientId),
        resolution = resolution,
        pendingBuiltInConsume = pendingConsume,
    )
}

// ---------- URL #template=<base64url> Share Serialization ----------

/**
 * Encodes a sanitized shareable template (stripping any local signing key references) to base64url.
 */
fun encodeOpenId4VpTemplateToBase64Url(draft: OpenId4VpRequestDraft): String {
    val obj = buildJsonObject {
        put("v", 1)
        putJsonArray("credentials") {
            draft.credentials.forEach { cred ->
                addJsonObject {
                    put("id", cred.id)
                    put("format", cred.format.name)
                    put("docType", cred.docType)
                    putJsonArray("vctValues") { cred.vctValues.forEach { add(it) } }
                    put("keyBindingRequired", cred.keyBindingRequired)
                    put("multiple", cred.multiple)
                    putJsonArray("zkSystemSpecIds") { cred.zkSystemSpecIds.forEach { add(it) } }
                    putJsonArray("claims") {
                        cred.claims.forEach { c ->
                            addJsonObject {
                                put("id", c.id)
                                putJsonArray("path") { c.path.forEach { add(it) } }
                                put("intentToRetain", c.intentToRetain)
                                if (c.values.isNotEmpty()) {
                                    put("values", JsonArray(c.values))
                                }
                            }
                        }
                    }
                    putJsonArray("claimSets") {
                        cred.claimSets.forEach { cs -> add(JsonArray(cs.map { JsonPrimitive(it) })) }
                    }
                    putJsonArray("trustedAuthorityAkis") { cred.trustedAuthorityAkis.forEach { add(it) } }
                }
            }
        }
        putJsonArray("credentialSets") {
            draft.credentialSets.forEach { cs ->
                addJsonObject {
                    put("required", cs.required)
                    putJsonArray("options") {
                        cs.options.forEach { opt -> add(JsonArray(opt.map { JsonPrimitive(it) })) }
                    }
                }
            }
        }
        putJsonArray("transactionData") {
            draft.transactionData.forEach { tx ->
                addJsonObject {
                    put("type", tx.type)
                    putJsonArray("credentialIds") { tx.credentialIds.forEach { add(it) } }
                    put("jsonPayload", tx.jsonPayload)
                }
            }
        }
        draft.rawDcqlOverride?.let { put("rawDcqlOverride", it) }
        put("transportMode", draft.transportMode.name)
        put("authMode", draft.authMode.name)
        put("encryptResponse", draft.encryptResponse)
        putJsonArray("responseEncryptionKeys") {
            draft.responseEncryptionKeys.forEach { keyDraft ->
                addJsonObject {
                    put("alg", keyDraft.alg.joseAlgorithmIdentifier ?: "ECDH-ES")
                    put("curve", keyDraft.curve.name)
                    put("kid", keyDraft.kid)
                }
            }
        }
        putJsonObject("clientMetadata") {
            val cm = draft.clientMetadata
            putJsonArray("encryptedResponseEncValues") {
                cm.encryptedResponseEncValues.forEach { add(it) }
            }
            put("autoScopeVpFormats", cm.autoScopeVpFormats)
            put("includeMsoMdoc", cm.includeMsoMdoc)
            put("includeMsoMdocZk", cm.includeMsoMdocZk)
            put("includeSdJwtVc", cm.includeSdJwtVc)
            putJsonObject("msoMdoc") {
                cm.msoMdoc.issuerAuthAlgValues?.let { algs ->
                    putJsonArray("issuerAuthAlgValues") { algs.forEach { add(it) } }
                }
                cm.msoMdoc.deviceAuthAlgValues?.let { algs ->
                    putJsonArray("deviceAuthAlgValues") { algs.forEach { add(it) } }
                }
            }
            putJsonObject("msoMdocZk") {
                cm.msoMdocZk.issuerAuthAlgValues?.let { algs ->
                    putJsonArray("issuerAuthAlgValues") { algs.forEach { add(it) } }
                }
                cm.msoMdocZk.deviceAuthAlgValues?.let { algs ->
                    putJsonArray("deviceAuthAlgValues") { algs.forEach { add(it) } }
                }
            }
            putJsonObject("sdJwtVc") {
                cm.sdJwtVc.sdJwtAlgValues?.let { algs ->
                    putJsonArray("sdJwtAlgValues") { algs.forEach { add(it) } }
                }
                cm.sdJwtVc.kbJwtAlgValues?.let { algs ->
                    putJsonArray("kbJwtAlgValues") { algs.forEach { add(it) } }
                }
            }
            if (cm.otherFormats.isNotEmpty()) {
                putJsonObject("otherFormats") {
                    cm.otherFormats.forEach { (fmt, fmtObj) -> put(fmt, fmtObj) }
                }
            }
        }
        put("requireApv", draft.requireApv)
        put("includeState", draft.includeState)
        put("uriScheme", draft.uriScheme)
        put("uriRequestPassingMode", draft.uriRequestPassingMode.name)
        put("includeExpiration", draft.includeExpiration)
        put("expiresInSeconds", draft.expiresInSeconds)
        put("audience", draft.audience)
        if (draft.expectedOrigins.isNotEmpty()) {
            putJsonArray("expectedOrigins") { draft.expectedOrigins.forEach { add(it) } }
        }
        if (draft.additionalClaims.isNotEmpty()) {
            putJsonObject("additionalClaims") {
                draft.additionalClaims.forEach { (k, v) -> put(k, v) }
            }
        }
    }
    val encoded = Json.encodeToString(JsonObject.serializer(), obj)
    require(!containsPrivateKeyMaterial(encoded)) {
        "Template unexpectedly contains private key material"
    }
    return encoded.encodeToByteString().toBase64Url()
}

/**
 * Decodes a base64url template snapshot back into an [OpenId4VpRequestDraft].
 */
fun decodeOpenId4VpTemplateFromBase64Url(raw: String, defaultKeyRef: String? = null): OpenId4VpRequestDraft {
    val clean = raw.trim()
    require(clean.length <= MAX_OPENID4VP_TEMPLATE_JSON_CHARS * 2) {
        "Template payload exceeds maximum size"
    }
    val jsonStr = clean.fromBase64Url().decodeToString()
    require(jsonStr.length <= MAX_OPENID4VP_TEMPLATE_JSON_CHARS) {
        "Decoded template JSON exceeds $MAX_OPENID4VP_TEMPLATE_JSON_CHARS characters"
    }
    require(!containsPrivateKeyMaterial(jsonStr)) {
        "Template contains forbidden private key fields"
    }
    validateJsonNestingDepth(jsonStr, MAX_OPENID4VP_JSON_NESTING_DEPTH)
    val elem = Json.parseToJsonElement(jsonStr)
    val obj = elem as? JsonObject
        ?: throw IllegalArgumentException("Template payload must be a JSON object")
    val version = obj["v"]?.jsonPrimitive?.intOrNull ?: 0
    require(version == 1) { "Unsupported OpenID4VP template version $version" }

    val creds = obj["credentials"]?.jsonArray?.map { cElem ->
        val cObj = cElem.jsonObject
        val fmt = OpenId4VpCredentialFormat.valueOf(
            cObj["format"]?.jsonPrimitive?.content ?: OpenId4VpCredentialFormat.MSO_MDOC.name
        )
        val claims = cObj["claims"]?.jsonArray?.map { clElem ->
            val clObj = clElem.jsonObject
            val values = clObj["values"]?.takeUnless { it is JsonNull }?.jsonArray?.let { arr ->
                require(arr.size <= MAX_OPENID4VP_CLAIM_FILTER_VALUES) {
                    "Claim filter 'values' exceeds $MAX_OPENID4VP_CLAIM_FILTER_VALUES entries"
                }
                arr.map { vElem ->
                    val prim = vElem as? JsonPrimitive
                        ?: throw IllegalArgumentException("Each entry in claim 'values' must be a JSON primitive")
                    require(prim !is JsonNull) { "Claim 'values' cannot contain null" }
                    if (!prim.isString && prim.booleanOrNull == null) {
                        val num = prim.doubleOrNull
                        require(num != null && num.isFinite()) {
                            "Invalid numeric entry in claim 'values'"
                        }
                    }
                    prim
                }
            } ?: emptyList()
            OpenId4VpClaimDraft(
                id = clObj["id"]?.jsonPrimitive?.content ?: "",
                path = clObj["path"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList(),
                intentToRetain = clObj["intentToRetain"]?.jsonPrimitive?.booleanOrNull ?: false,
                values = values,
            )
        } ?: emptyList()
        val claimSets = cObj["claimSets"]?.jsonArray?.map { csElem ->
            csElem.jsonArray.map { it.jsonPrimitive.content }
        } ?: emptyList()
        val trustedAkis = cObj["trustedAuthorityAkis"]?.takeUnless { it is JsonNull }?.jsonArray?.let { arr ->
            require(arr.size <= MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS) {
                "trustedAuthorityAkis exceeds $MAX_OPENID4VP_TRUSTED_AUTHORITY_AKIS entries"
            }
            arr.map { validateBase64UrlAki(it.jsonPrimitive.content) }.distinct()
        } ?: emptyList()
        OpenId4VpCredentialQueryDraft(
            id = cObj["id"]?.jsonPrimitive?.content ?: "cred1",
            format = fmt,
            docType = cObj["docType"]?.jsonPrimitive?.content ?: "",
            vctValues = cObj["vctValues"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList(),
            keyBindingRequired = cObj["keyBindingRequired"]?.jsonPrimitive?.booleanOrNull ?: true,
            multiple = cObj["multiple"]?.jsonPrimitive?.booleanOrNull ?: false,
            zkSystemSpecIds = cObj["zkSystemSpecIds"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList(),
            claims = claims,
            claimSets = claimSets,
            trustedAuthorityAkis = trustedAkis,
        )
    } ?: emptyList()

    val credSets = obj["credentialSets"]?.jsonArray?.mapIndexed { idx, sElem ->
        val sObj = sElem.jsonObject
        OpenId4VpCredentialSetDraft(
            id = "set_$idx",
            options = sObj["options"]?.jsonArray?.map { opt ->
                opt.jsonArray.map { it.jsonPrimitive.content }
            } ?: emptyList(),
            required = sObj["required"]?.jsonPrimitive?.booleanOrNull ?: true,
        )
    } ?: emptyList()

    val txData = obj["transactionData"]?.jsonArray?.mapIndexed { idx, tElem ->
        val tObj = tElem.jsonObject
        OpenId4VpTransactionDataDraft(
            id = newUiId("tx_$idx"),
            type = tObj["type"]?.jsonPrimitive?.content ?: "custom",
            credentialIds = tObj["credentialIds"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList(),
            jsonPayload = tObj["jsonPayload"]?.jsonPrimitive?.content ?: "{}",
        )
    } ?: emptyList()

    val supportedCurves = supportedOpenId4VpEncryptionCurves()
    val supportedCurvesSet = supportedCurves.toSet()
    val supportedResponseAlgs = supportedOpenId4VpResponseEncryptionAlgs().toSet()
    val responseEncKeys = obj["responseEncryptionKeys"]?.jsonArray?.let { keyArr ->
        require(keyArr.size <= MAX_OPENID4VP_ENCRYPTION_KEYS) {
            "Template contains too many responseEncryptionKeys (max $MAX_OPENID4VP_ENCRYPTION_KEYS)"
        }
        keyArr.mapIndexedNotNull { idx, elem ->
            val kObj = elem.jsonObject
            val alg = if (kObj.containsKey("alg")) {
                (kObj["alg"] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }?.content
                    ?.let { runCatching { Algorithm.fromJoseAlgorithmIdentifier(it) }.getOrNull() }
                    ?: return@mapIndexedNotNull null
            } else {
                Algorithm.ECDH_ES
            }
            if (alg !in supportedResponseAlgs) return@mapIndexedNotNull null
            val curve = if (alg == Algorithm.ECDH_ES) {
                kObj["curve"]?.jsonPrimitive?.content
                    ?.let { runCatching { EcCurve.valueOf(it) }.getOrNull() }
                    ?.takeIf { it in supportedCurvesSet }
                    ?: return@mapIndexedNotNull null
            } else {
                val kemCurve = alg.hpkeCipherSuite?.kem?.let(::hpkeKemCurve)
                if (kemCurve != null && kemCurve in supportedCurvesSet) kemCurve else supportedCurves.first()
            }
            val kid = (kObj["kid"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
            OpenId4VpResponseEncryptionKeyDraft(
                id = "enc_key_${idx + 1}",
                curve = curve,
                kid = kid,
                alg = alg,
            )
        }.ifEmpty { defaultOpenId4VpResponseEncryptionKeys() }
    } ?: run {
        val legacyCurve = obj["responseEncryptionCurve"]?.jsonPrimitive?.content
            ?.let { runCatching { EcCurve.valueOf(it) }.getOrNull() }
            ?.takeIf { it in supportedCurvesSet }
            ?: supportedCurves.first()
        listOf(
            OpenId4VpResponseEncryptionKeyDraft(
                id = "enc_key_1",
                curve = legacyCurve,
                kid = "enc-1",
                alg = Algorithm.ECDH_ES,
            )
        )
    }

    val supportedEncs = supportedOpenId4VpEncryptionAlgorithms()
    val clientMetaObj = obj["clientMetadata"]?.jsonObject
    val clientMetadata = if (clientMetaObj != null) {
        fun decodeOptIntList(src: JsonObject, field: String): List<Int>? {
            val elem = src[field] ?: return null
            if (elem is JsonNull) return null
            val arr = elem.jsonArray
            require(arr.isNotEmpty()) { "clientMetadata.$field must not be empty" }
            return arr.map { item ->
                val prim = item as? JsonPrimitive
                    ?: throw IllegalArgumentException("clientMetadata.$field entries must be integers")
                require(!prim.isString && prim.booleanOrNull == null) {
                    "clientMetadata.$field entries must be integers"
                }
                prim.intOrNull ?: throw IllegalArgumentException("Invalid integer in clientMetadata.$field")
            }.distinct()
        }
        fun decodeOptStrList(src: JsonObject, field: String): List<String>? {
            val elem = src[field] ?: return null
            if (elem is JsonNull) return null
            val arr = elem.jsonArray
            require(arr.isNotEmpty()) { "clientMetadata.$field must not be empty" }
            return arr.map { item ->
                val prim = item as? JsonPrimitive
                    ?: throw IllegalArgumentException("clientMetadata.$field entries must be strings")
                require(prim.isString && prim.content.isNotBlank()) {
                    "clientMetadata.$field entries must be non-blank strings"
                }
                prim.content
            }.distinct()
        }
        val rawEncList = decodeOptStrList(clientMetaObj, "encryptedResponseEncValues")
            ?.filter { it in supportedEncs }
            ?.distinct()
            ?.takeIf { it.isNotEmpty() }
            ?: supportedEncs
        val defaultMdoc = defaultOpenId4VpMsoMdocFormatDraft()
        val mdocObj = clientMetaObj["msoMdoc"]?.jsonObject
        val mdocDraft = if (mdocObj != null) {
            OpenId4VpMdocFormatDraft(
                issuerAuthAlgValues = decodeOptIntList(mdocObj, "issuerAuthAlgValues"),
                deviceAuthAlgValues = decodeOptIntList(mdocObj, "deviceAuthAlgValues"),
            )
        } else {
            defaultMdoc
        }
        val zkObj = clientMetaObj["msoMdocZk"]?.jsonObject
        val zkDraft = if (zkObj != null) {
            OpenId4VpMdocFormatDraft(
                issuerAuthAlgValues = decodeOptIntList(zkObj, "issuerAuthAlgValues"),
                deviceAuthAlgValues = decodeOptIntList(zkObj, "deviceAuthAlgValues"),
            )
        } else {
            OpenId4VpMdocFormatDraft(issuerAuthAlgValues = null, deviceAuthAlgValues = null)
        }
        val sdJwtObj = clientMetaObj["sdJwtVc"]?.jsonObject
        val sdJwtDraft = if (sdJwtObj != null) {
            OpenId4VpSdJwtFormatDraft(
                sdJwtAlgValues = decodeOptStrList(sdJwtObj, "sdJwtAlgValues"),
                kbJwtAlgValues = decodeOptStrList(sdJwtObj, "kbJwtAlgValues"),
            )
        } else {
            defaultOpenId4VpSdJwtFormatDraft()
        }
        val otherFormats = clientMetaObj["otherFormats"]?.jsonObject
            ?.mapValues { (_, v) -> v.jsonObject }
            ?: emptyMap()
        OpenId4VpClientMetadataDraft(
            encryptedResponseEncValues = rawEncList,
            autoScopeVpFormats = clientMetaObj["autoScopeVpFormats"]?.jsonPrimitive?.booleanOrNull ?: true,
            includeMsoMdoc = clientMetaObj["includeMsoMdoc"]?.jsonPrimitive?.booleanOrNull ?: true,
            includeMsoMdocZk = clientMetaObj["includeMsoMdocZk"]?.jsonPrimitive?.booleanOrNull ?: true,
            includeSdJwtVc = clientMetaObj["includeSdJwtVc"]?.jsonPrimitive?.booleanOrNull ?: true,
            msoMdoc = mdocDraft,
            msoMdocZk = zkDraft,
            sdJwtVc = sdJwtDraft,
            otherFormats = otherFormats,
        )
    } else {
        val legacyEncAlg = obj["responseEncryptionEncAlg"]?.jsonPrimitive?.content
            ?.takeIf { it in supportedEncs }
        OpenId4VpClientMetadataDraft(
            encryptedResponseEncValues = if (legacyEncAlg != null) listOf(legacyEncAlg) else supportedEncs,
        )
    }

    val scheme = validateOpenId4VpScheme(obj["uriScheme"]?.jsonPrimitive?.content ?: "openid4vp")
        ?: "openid4vp"

    val expectedOriginsList = obj["expectedOrigins"]?.takeUnless { it is JsonNull }?.jsonArray?.let { arr ->
        require(arr.size <= MAX_OPENID4VP_EXPECTED_ORIGINS) {
            "Template contains too many expectedOrigins (max $MAX_OPENID4VP_EXPECTED_ORIGINS)"
        }
        arr.map { elem ->
            val prim = elem as? JsonPrimitive
                ?: throw IllegalArgumentException("expectedOrigins entries must be strings")
            require(prim.isString && prim.content.isNotBlank()) {
                "expectedOrigins entries must be non-blank strings"
            }
            prim.content.trim()
        }.distinct()
    } ?: emptyList()

    val additionalClaimsObj = obj["additionalClaims"]?.takeUnless { it is JsonNull }?.jsonObject
    val decodedAdditionalClaims = if (additionalClaimsObj != null) {
        require(additionalClaimsObj.size <= MAX_OPENID4VP_ADDITIONAL_CLAIMS) {
            "Template contains too many additionalClaims (max $MAX_OPENID4VP_ADDITIONAL_CLAIMS)"
        }
        buildMap {
            additionalClaimsObj.forEach { (k, v) ->
                require(k.isNotBlank()) { "Additional claim name must not be blank" }
                require(k !in OPENID4VP_STANDARD_CLAIM_NAMES) {
                    "Standard OpenID4VP claim '$k' cannot appear in additionalClaims"
                }
                put(k, v)
            }
        }
    } else {
        emptyMap()
    }

    val signers = if (defaultKeyRef != null) {
        listOf(OpenId4VpSigningEntry(id = newUiId("signer"), keyRef = defaultKeyRef))
    } else {
        emptyList()
    }

    return OpenId4VpRequestDraft(
        credentials = creds,
        credentialSets = credSets,
        transactionData = txData,
        rawDcqlOverride = (obj["rawDcqlOverride"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        transportMode = obj["transportMode"]?.jsonPrimitive?.content
            ?.let { runCatching { OpenId4VpTransportMode.valueOf(it) }.getOrNull() }
            ?: OpenId4VpTransportMode.W3C_DC_API,
        authMode = obj["authMode"]?.jsonPrimitive?.content
            ?.let { runCatching { OpenId4VpRequestAuthMode.valueOf(it) }.getOrNull() }
            ?: OpenId4VpRequestAuthMode.SIGNED,
        signers = signers,
        encryptResponse = obj["encryptResponse"]?.jsonPrimitive?.booleanOrNull ?: true,
        responseEncryptionKeys = responseEncKeys,
        clientMetadata = clientMetadata,
        requireApv = obj["requireApv"]?.jsonPrimitive?.booleanOrNull ?: true,
        includeState = obj["includeState"]?.jsonPrimitive?.booleanOrNull ?: true,
        uriScheme = scheme,
        uriRequestPassingMode = obj["uriRequestPassingMode"]?.jsonPrimitive?.content
            ?.let { runCatching { OpenId4VpUriRequestPassingMode.valueOf(it) }.getOrNull() }
            ?: OpenId4VpUriRequestPassingMode.REQUEST_URI_GET,
        includeExpiration = obj["includeExpiration"]?.jsonPrimitive?.booleanOrNull ?: true,
        expiresInSeconds = obj["expiresInSeconds"]?.jsonPrimitive?.intOrNull?.coerceIn(30, 86_400) ?: 300,
        audience = (obj["audience"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: "https://self-issued.me/v2",
        expectedOrigins = expectedOriginsList,
        additionalClaims = decodedAdditionalClaims,
    )
}
