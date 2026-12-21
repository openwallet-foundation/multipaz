@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.PrivateKey
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentAttributeGroup
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.mpzpass.MpzPassClaimMetadata
import org.multipaz.mpzpass.MpzPassGroupMetadata
import org.multipaz.mpzpass.MpzPassMetadata
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.util.toBase64Url
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

internal val ALLOWED_MPZPASS_DEVICE_KEY_ALGORITHMS: List<String> = listOf(
    "P256",
    "P384",
    "P521",
    "Ed25519",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
)

internal val MPZPASS_ARTIFACT_TTL: Duration = 15.minutes
internal val MPZPASS_SAFE_TOKEN_REGEX = Regex("^[A-Za-z0-9_-]{16,64}$")

/**
 * Request body for `POST /api/issuer/mpzpass`.
 */
@Serializable
data class MpzPassGenerateRequestDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("identity_id") val identityId: String? = null,
    val draft: CredentialClaimsDraft? = null,
    val keyless: Boolean? = null,
    @SerialName("device_key_algorithm") val deviceKeyAlgorithm: String = "P256",
    @SerialName("credential_count") val credentialCount: Int = 1,
    @SerialName("user_authentication_required") val userAuthenticationRequired: Boolean = false,
    val shareable: Boolean = false,
    @SerialName("sign_pass_envelope") val signPassEnvelope: Boolean = true,
    @SerialName("include_claim_groups_metadata") val includeClaimGroupsMetadata: Boolean = true,
    @SerialName("include_iso_mdoc_claims_metadata") val includeIsoMdocClaimsMetadata: Boolean = true,
    @SerialName("include_sd_jwt_vc_claims_metadata") val includeSdJwtVcClaimsMetadata: Boolean = true,
)

/**
 * Response body for `POST /api/issuer/mpzpass`.
 */
@Serializable
data class MpzPassGenerateResponseDto(
    @SerialName("configuration_id") val configurationId: String,
    val token: String,
    val filename: String,
    @SerialName("download_url") val downloadUrl: String,
    @SerialName("byte_size") val byteSize: Int,
    @SerialName("credential_count") val credentialCount: Int,
    val keyless: Boolean,
    @SerialName("signed_envelope") val signedEnvelope: Boolean,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
)

/**
 * Ephemeral generated `.mpzpass` artifact kept strictly in RAM for direct/QR download.
 */
data class MpzPassArtifact(
    val instanceId: String,
    val filename: String,
    val bytes: ByteArray,
    val expiresAtEpochSeconds: Long,
)

/**
 * Bounded, RAM-only store of short-lived generated `.mpzpass` artifacts.
 *
 * Key-bound `.mpzpass` files embed `deviceKeyPrivate`, so artifacts are never written to SQLite
 * or disk, are defensively copied on read, and are zeroed upon expiration, eviction, or admin
 * revocation/deletion.
 */
class MpzPassArtifactStore(
    private val clock: Clock = Clock.System,
    private val random: Random = Crypto.secureRandom,
    private val maxEntries: Int = 100,
    private val maxTotalBytes: Long = 64L * 1024L * 1024L,
    private val maxArtifactBytes: Int = 4 * 1024 * 1024,
) {
    private val mutex = Mutex()
    private val entries = LinkedHashMap<String, MpzPassArtifact>()
    private var totalBytes: Long = 0L

    /**
     * Stores a defensive copy of [bytes] under a fresh high-entropy base64url token and returns
     * `(token, expiresAtEpochSeconds)`.
     */
    suspend fun put(
        instanceId: String,
        filename: String,
        bytes: ByteArray,
        ttl: Duration = MPZPASS_ARTIFACT_TTL,
    ): Pair<String, Long> = mutex.withLock {
        require(bytes.size <= maxArtifactBytes) {
            "Generated .mpzpass exceeds maximum size of $maxArtifactBytes bytes"
        }
        val now = clock.now()
        pruneExpiredLocked(now.epochSeconds)
        while (entries.isNotEmpty() &&
            (entries.size >= maxEntries || totalBytes + bytes.size.toLong() > maxTotalBytes)
        ) {
            val oldestKey = entries.keys.first()
            removeAndZeroLocked(oldestKey)
        }
        var token = ByteString(random.nextBytes(18)).toBase64Url()
        while (entries.containsKey(token)) {
            token = ByteString(random.nextBytes(18)).toBase64Url()
        }
        val expiresAt = (now + ttl).epochSeconds
        val copy = bytes.copyOf()
        entries[token] = MpzPassArtifact(
            instanceId = instanceId,
            filename = filename,
            bytes = copy,
            expiresAtEpochSeconds = expiresAt,
        )
        totalBytes += copy.size.toLong()
        token to expiresAt
    }

    /**
     * Returns a defensive copy of the live artifact for [token], or `null` if unknown/expired.
     */
    suspend fun get(token: String): MpzPassArtifact? = mutex.withLock {
        if (!MPZPASS_SAFE_TOKEN_REGEX.matches(token)) return@withLock null
        val nowEpoch = clock.now().epochSeconds
        val existing = entries[token] ?: return@withLock null
        if (existing.expiresAtEpochSeconds <= nowEpoch) {
            removeAndZeroLocked(token)
            return@withLock null
        }
        existing.copy(bytes = existing.bytes.copyOf())
    }

    /**
     * Immediately removes and zeroes any live artifacts belonging to [instanceId].
     */
    suspend fun deleteByInstanceId(instanceId: String) = mutex.withLock {
        val matchingKeys = entries.entries
            .filter { it.value.instanceId == instanceId }
            .map { it.key }
        for (k in matchingKeys) {
            removeAndZeroLocked(k)
        }
    }

    private fun pruneExpiredLocked(nowEpoch: Long) {
        val expiredKeys = entries.entries
            .filter { it.value.expiresAtEpochSeconds <= nowEpoch }
            .map { it.key }
        for (k in expiredKeys) {
            removeAndZeroLocked(k)
        }
    }

    private fun removeAndZeroLocked(key: String) {
        val removed = entries.remove(key) ?: return
        totalBytes -= removed.bytes.size.toLong()
        removed.bytes.fill(0)
    }
}

/**
 * Generates an ephemeral device binding [PrivateKey] for an `.mpzpass` credential.
 */
internal suspend fun createMpzPassDeviceKey(algId: String): PrivateKey = when (algId.trim()) {
    "P256" -> Crypto.createEcPrivateKey(EcCurve.P256)
    "P384" -> Crypto.createEcPrivateKey(EcCurve.P384)
    "P521" -> Crypto.createEcPrivateKey(EcCurve.P521)
    "Ed25519" -> Crypto.createEcPrivateKey(EcCurve.ED25519)
    "ML-DSA-44" -> Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_44)
    "ML-DSA-65" -> Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
    "ML-DSA-87" -> Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_87)
    else -> throw IllegalArgumentException(
        "Unsupported device_key_algorithm '$algId' (expected one of $ALLOWED_MPZPASS_DEVICE_KEY_ALGORITHMS)"
    )
}

private fun DocumentAttributeType.toMpzPassMetadataType(): DocumentAttributeType = when (this) {
    is DocumentAttributeType.StringOptions -> DocumentAttributeType.String
    is DocumentAttributeType.IntegerOptions -> DocumentAttributeType.Number
    else -> this
}

private fun String.toMpzPassFieldType(): DocumentAttributeType = when (this) {
    "number", "int_enum" -> DocumentAttributeType.Number
    "boolean" -> DocumentAttributeType.Boolean
    "date" -> DocumentAttributeType.Date
    "datetime" -> DocumentAttributeType.DateTime
    "image" -> DocumentAttributeType.Picture
    "driving_privileges", "string_list" -> DocumentAttributeType.ComplexType
    else -> DocumentAttributeType.String
}

private fun DocumentAttributeGroup.toMpzPassGroupMetadata(): MpzPassGroupMetadata =
    MpzPassGroupMetadata(
        displayName = mapOf("en-US" to displayName.ifBlank { identifier }),
        description = description.takeIf { it.isNotBlank() }?.let { mapOf("en-US" to it) },
        icon = icon,
        sensitivity = sensitivity,
        minClaimsToGroup = minClaimsToGroup.coerceAtLeast(1),
    )

private fun DocumentAttribute.toMpzPassClaimMetadata(includeClaimGroups: Boolean): MpzPassClaimMetadata =
    MpzPassClaimMetadata(
        displayName = mapOf("en-US" to displayName.ifBlank { identifier }),
        description = description.takeIf { it.isNotBlank() }?.let { mapOf("en-US" to it) },
        type = type.toMpzPassMetadataType(),
        icon = icon,
        sensitivity = sensitivity,
        groupId = if (includeClaimGroups) group?.identifier else null,
    )

/**
 * Builds [MpzPassMetadata] for [factory] and [resolvedDraft] according to the requested toggle
 * flags. Returns `null` when no metadata section is populated.
 */
internal fun buildMpzPassMetadata(
    factory: ToolsCredentialFactory,
    resolvedDraft: ResolvedCredentialDraft,
    includeClaimGroups: Boolean,
    includeIsoMdocClaims: Boolean,
    includeSdJwtVcClaims: Boolean,
): MpzPassMetadata? {
    val groupsMap = linkedMapOf<String, MpzPassGroupMetadata>()
    val mdocClaimsMap = linkedMapOf<String, LinkedHashMap<String, MpzPassClaimMetadata>>()
    val sdJwtClaimsMap = linkedMapOf<JsonArray, MpzPassClaimMetadata>()
    var portraitEquivalence = if (includeIsoMdocClaims && factory.format is CredentialFormat.Mdoc) {
        factory.documentType.mdocDocumentType?.supportsPortraitImageEquivalence
    } else {
        null
    }

    when (factory.format) {
        is CredentialFormat.Mdoc -> {
            val mdocDocType = factory.documentType.mdocDocumentType
            if (mdocDocType != null) {
                for ((namespace, mdocNs) in mdocDocType.namespaces) {
                    if (includeClaimGroups) {
                        for (de in mdocNs.dataElements.values) {
                            val group = de.attribute.group ?: continue
                            groupsMap.putIfAbsent(group.identifier, group.toMpzPassGroupMetadata())
                        }
                    }
                    if (includeIsoMdocClaims && mdocNs.dataElements.isNotEmpty()) {
                        val nsMap = mdocClaimsMap.getOrPut(namespace) { linkedMapOf() }
                        for ((elemId, de) in mdocNs.dataElements) {
                            nsMap[elemId] = de.attribute.toMpzPassClaimMetadata(includeClaimGroups)
                        }
                    }
                }
            }
            if (includeIsoMdocClaims) {
                for (group in resolvedDraft.base.groups) {
                    val includedFields = group.fields.filter { it.included }
                    if (includedFields.isEmpty()) continue
                    val nsMap = mdocClaimsMap.getOrPut(group.id) { linkedMapOf() }
                    for (field in includedFields) {
                        nsMap.putIfAbsent(
                            field.id,
                            MpzPassClaimMetadata(
                                displayName = mapOf("en-US" to field.label.ifBlank { field.id }),
                                type = field.type.toMpzPassFieldType(),
                                groupId = null,
                            ),
                        )
                    }
                }
            }
            if (portraitEquivalence != null && !includeIsoMdocClaims) {
                portraitEquivalence = null
            }
        }
        is CredentialFormat.SdJwt -> {
            val jsonDocType = factory.documentType.jsonDocumentType
            if (jsonDocType != null) {
                for ((claimId, attr) in jsonDocType.claims) {
                    if (includeClaimGroups) {
                        attr.group?.let { g ->
                            groupsMap.putIfAbsent(g.identifier, g.toMpzPassGroupMetadata())
                        }
                        for (child in attr.embeddedAttributes) {
                            child.group?.let { g ->
                                groupsMap.putIfAbsent(g.identifier, g.toMpzPassGroupMetadata())
                            }
                        }
                    }
                    if (includeSdJwtVcClaims) {
                        val rootPath = buildJsonArray { add(claimId) }
                        sdJwtClaimsMap[rootPath] = attr.toMpzPassClaimMetadata(includeClaimGroups)
                        for (child in attr.embeddedAttributes) {
                            val childPath = buildJsonArray {
                                add(claimId)
                                add(child.identifier)
                            }
                            sdJwtClaimsMap[childPath] = child.toMpzPassClaimMetadata(includeClaimGroups)
                        }
                    }
                }
            }
            if (includeSdJwtVcClaims) {
                for (group in resolvedDraft.base.groups) {
                    for (field in group.fields) {
                        if (!field.included) continue
                        val claimPath = when {
                            group.id != "claims" -> buildJsonArray {
                                add(group.id)
                                add(field.id)
                            }
                            '.' in field.id -> buildJsonArray {
                                field.id.split('.').filter { it.isNotEmpty() }.forEach { add(it) }
                            }
                            else -> buildJsonArray { add(field.id) }
                        }
                        if (claimPath.isNotEmpty()) {
                            sdJwtClaimsMap.putIfAbsent(
                                claimPath,
                                MpzPassClaimMetadata(
                                    displayName = mapOf("en-US" to field.label.ifBlank { field.id }),
                                    type = field.type.toMpzPassFieldType(),
                                    groupId = null,
                                ),
                            )
                        }
                    }
                }
            }
        }
    }

    val nonEmptyMdocClaims = mdocClaimsMap.filterValues { it.isNotEmpty() }
    if (groupsMap.isEmpty() && nonEmptyMdocClaims.isEmpty() && sdJwtClaimsMap.isEmpty() && portraitEquivalence == null) {
        return null
    }
    return MpzPassMetadata(
        claimGroupsMetadata = groupsMap,
        isoMdocClaimsMetadata = nonEmptyMdocClaims,
        isoMdocPortraitEquivalenceData = portraitEquivalence,
        sdJwtVcClaimsMetadata = sdJwtClaimsMap,
    )
}
