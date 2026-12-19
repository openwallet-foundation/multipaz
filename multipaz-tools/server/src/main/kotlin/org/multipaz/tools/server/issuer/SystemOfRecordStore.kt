@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import org.multipaz.jpeg2000.decodeJpeg2000ToBufferedImage
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import java.awt.Color
import java.awt.Font
import java.awt.RenderingHints
import java.awt.geom.AffineTransform
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.UUID
import javax.imageio.IIOImage
import javax.imageio.ImageIO
import javax.imageio.ImageWriteParam
import kotlin.time.Clock

/** Thrown when attempting to create an identity with an ID that already exists (case-insensitive). */
class DuplicateIdentityException(message: String) : RuntimeException(message)

/** Thrown when an identity ID does not exist in the System of Record. */
class IdentityNotFoundException(message: String) : RuntimeException(message)

/**
 * Structured postal address stored inside [IdentityProfile].
 */
@Serializable
data class IdentityAddress(
    val formatted: String = "",
    val street: String = "",
    @SerialName("house_number") val houseNumber: String = "",
    val unit: String = "",
    val locality: String = "",
    val region: String = "",
    @SerialName("postal_code") val postalCode: String = "",
    val country: String = "",
    @SerialName("us_county_code") val usCountyCode: String = "",
)

/**
 * Person-only identity schema stored in the System of Record.
 *
 * Document-specific values (driver license numbers, payment cards, loyalty memberships,
 * movie tickets) are intentionally NOT stored here; credential factories
 * synthesize sane/randomized defaults at provisioning time.
 */
@Serializable
data class IdentityProfile(
    @SerialName("given_name") val givenName: String,
    @SerialName("family_name") val familyName: String,
    @SerialName("birth_date") val birthDate: String,
    val sex: Int? = null,
    @SerialName("birth_place") val birthPlace: String = "",
    val nationality: List<String> = emptyList(),
    @SerialName("person_identifier") val personIdentifier: String = "",
    @SerialName("portrait_capture_date") val portraitCaptureDate: String = "",
    @SerialName("given_name_unicode") val givenNameUnicode: String = "",
    @SerialName("family_name_unicode") val familyNameUnicode: String = "",
    val address: IdentityAddress = IdentityAddress(),
    val height: Int? = null,
    val weight: Int? = null,
    @SerialName("eye_colour") val eyeColour: String = "",
    @SerialName("hair_colour") val hairColour: String = "",
    @SerialName("organ_donor") val organDonor: Int? = null,
)

/**
 * Stored identity record in the unified person-only System of Record.
 */
@Serializable
data class IdentityRecord(
    val id: String,
    @SerialName("built_in") val builtIn: Boolean = false,
    @SerialName("portrait_resource") val portraitResource: String? = null,
    @SerialName("portrait_base64") val portraitBase64: String? = null,
    @SerialName("portrait_media_type") val portraitMediaType: String = "image/jpeg",
    @SerialName("signature_resource") val signatureResource: String? = null,
    @SerialName("signature_base64") val signatureBase64: String? = null,
    @SerialName("signature_media_type") val signatureMediaType: String = "image/jpeg",
    val profile: IdentityProfile,
) {
    /** Human-readable full name derived from [IdentityProfile.givenName] and [IdentityProfile.familyName]. */
    val displayName: String
        get() = "${profile.givenName.trim()} ${profile.familyName.trim()}".trim().ifEmpty { id }
}

/**
 * Public summary of one identity returned to `/issuer` and `/issuer/authorize`.
 */
@Serializable
data class IdentitySummaryDto(
    val id: String,
    @SerialName("built_in") val builtIn: Boolean,
    @SerialName("display_name") val displayName: String,
    @SerialName("given_name") val givenName: String,
    @SerialName("family_name") val familyName: String,
    @SerialName("birth_date") val birthDate: String,
    @SerialName("portrait_url") val portraitUrl: String?,
    @SerialName("portrait_media_type") val portraitMediaType: String,
    @SerialName("portrait_byte_size") val portraitByteSize: Int,
    @SerialName("signature_url") val signatureUrl: String? = null,
    @SerialName("signature_media_type") val signatureMediaType: String? = null,
    @SerialName("signature_byte_size") val signatureByteSize: Int = 0,
)

/**
 * Request body for creating or updating a custom identity via `/api/admin/identities`.
 *
 * Only [givenName], [familyName], and [birthDate] are required; any omitted/blank optional
 * person-bound field is deterministically auto-populated via [computeDefaultProfile].
 */
@Serializable
data class UpsertIdentityRequestDto(
    val id: String? = null,
    @SerialName("given_name") val givenName: String,
    @SerialName("family_name") val familyName: String,
    @SerialName("birth_date") val birthDate: String,
    val sex: Int? = null,
    @SerialName("birth_place") val birthPlace: String? = null,
    val nationality: List<String>? = null,
    @SerialName("person_identifier") val personIdentifier: String? = null,
    @SerialName("portrait_capture_date") val portraitCaptureDate: String? = null,
    @SerialName("given_name_unicode") val givenNameUnicode: String? = null,
    @SerialName("family_name_unicode") val familyNameUnicode: String? = null,
    val address: IdentityAddress? = null,
    val height: Int? = null,
    val weight: Int? = null,
    @SerialName("eye_colour") val eyeColour: String? = null,
    @SerialName("hair_colour") val hairColour: String? = null,
    @SerialName("organ_donor") val organDonor: Int? = null,
    @SerialName("portrait_base64") val portraitBase64: String? = null,
    @SerialName("clear_portrait") val clearPortrait: Boolean = false,
    @SerialName("signature_base64") val signatureBase64: String? = null,
    @SerialName("clear_signature") val clearSignature: Boolean = false,
)

/**
 * Full identity record view returned to `/admin`.
 */
@Serializable
data class AdminIdentityDto(
    val id: String,
    @SerialName("built_in") val builtIn: Boolean,
    @SerialName("display_name") val displayName: String,
    val profile: IdentityProfile,
    @SerialName("portrait_url") val portraitUrl: String? = null,
    @SerialName("portrait_media_type") val portraitMediaType: String? = null,
    @SerialName("portrait_byte_size") val portraitByteSize: Int = 0,
    @SerialName("signature_url") val signatureUrl: String? = null,
    @SerialName("signature_media_type") val signatureMediaType: String? = null,
    @SerialName("signature_byte_size") val signatureByteSize: Int = 0,
)

/**
 * Result of decoding an image into browser-renderable preview bytes.
 */
data class DecodedImagePreview(
    val mediaType: String,
    val bytes: ByteString,
)

/**
 * SQLite-backed person-only System of Record supporting the 7 seeded built-in personas and dynamic
 * identity CRUD exposed in `/admin`.
 */
class SystemOfRecordStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
) {
    private val mutex = Mutex()
    private val identities = linkedMapOf<String, IdentityRecord>()
    private var builtInOrder: Map<String, Int> = emptyMap()
    private val rawPortraitCache = mutableMapOf<String, Pair<ByteString, String>>()
    private val previewPortraitCache = mutableMapOf<String, DecodedImagePreview>()
    private val rawSignatureCache = mutableMapOf<String, Pair<ByteString, String>>()
    private val previewSignatureCache = mutableMapOf<String, DecodedImagePreview>()

    private suspend fun loadAllAndSeed() {
        val existingRows = table.enumerateWithData()
        for ((id, bytes) in existingRows) {
            val record = json.decodeFromString(IdentityRecord.serializer(), bytes.toByteArray().decodeToString())
            identities[id] = record
        }
        val seedJson = SystemOfRecordStore::class.java
            .getResourceAsStream(DEFAULT_IDENTITIES_RESOURCE)
            ?.bufferedReader(Charsets.UTF_8)
            ?.use { it.readText() }
            ?: throw IllegalStateException("Missing bundled resource $DEFAULT_IDENTITIES_RESOURCE")
        val seedList = json.decodeFromString(ListSerializer(IdentityRecord.serializer()), seedJson)
        builtInOrder = seedList.withIndex().associate { (idx, rec) -> rec.id to idx }
        for (seed in seedList) {
            val existing = identities[seed.id]
            if (existing == null) {
                val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), seed).encodeToByteArray())
                table.insert(key = seed.id, data = encoded)
                identities[seed.id] = seed
            } else if (existing.builtIn && existing != seed) {
                val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), seed).encodeToByteArray())
                table.update(key = seed.id, data = encoded)
                identities[seed.id] = seed
                clearImageCachesLocked(seed.id)
            }
        }
    }

    private fun clearImageCachesLocked(identityId: String) {
        rawPortraitCache.remove(identityId)
        previewPortraitCache.remove(identityId)
        rawSignatureCache.remove(identityId)
        previewSignatureCache.remove(identityId)
    }

    /**
     * Lists all identities in deterministic order (built-in personas in seed order, then custom
     * additions sorted alphabetically by display name and ID).
     */
    suspend fun listIdentityRecords(): List<IdentityRecord> = mutex.withLock {
        val builtIns = identities.values
            .filter { it.builtIn }
            .sortedWith(
                compareBy(
                    { builtInOrder[it.id] ?: Int.MAX_VALUE },
                    { it.displayName.lowercase() },
                    { it.id },
                )
            )
        val custom = identities.values
            .filterNot { it.builtIn }
            .sortedWith(compareBy({ it.displayName.lowercase() }, { it.id }))
        builtIns + custom
    }

    /**
     * Lists public summary DTOs for all identities.
     */
    suspend fun listIdentitySummaries(): List<IdentitySummaryDto> =
        listIdentityRecords().map { record ->
            val rawPortrait = getPortraitRaw(record.id)
            val rawSignature = getSignatureRaw(record.id)
            IdentitySummaryDto(
                id = record.id,
                builtIn = record.builtIn,
                displayName = record.displayName,
                givenName = record.profile.givenName,
                familyName = record.profile.familyName,
                birthDate = record.profile.birthDate,
                portraitUrl = if (rawPortrait != null) "/api/issuer/identities/${record.id}/portrait" else null,
                portraitMediaType = rawPortrait?.second ?: record.portraitMediaType,
                portraitByteSize = rawPortrait?.first?.size ?: 0,
                signatureUrl = if (rawSignature != null) "/api/issuer/identities/${record.id}/signature" else null,
                signatureMediaType = rawSignature?.second,
                signatureByteSize = rawSignature?.first?.size ?: 0,
            )
        }

    /**
     * Lists full [AdminIdentityDto] views for `/admin`.
     */
    suspend fun listAdminIdentities(): List<AdminIdentityDto> =
        listIdentityRecords().map { toAdminDto(it) }

    private suspend fun toAdminDto(record: IdentityRecord): AdminIdentityDto {
        val rawPortrait = getPortraitRaw(record.id)
        val rawSignature = getSignatureRaw(record.id)
        return AdminIdentityDto(
            id = record.id,
            builtIn = record.builtIn,
            displayName = record.displayName,
            profile = record.profile,
            portraitUrl = if (rawPortrait != null) "/api/issuer/identities/${record.id}/portrait" else null,
            portraitMediaType = rawPortrait?.second,
            portraitByteSize = rawPortrait?.first?.size ?: 0,
            signatureUrl = if (rawSignature != null) "/api/issuer/identities/${record.id}/signature" else null,
            signatureMediaType = rawSignature?.second,
            signatureByteSize = rawSignature?.first?.size ?: 0,
        )
    }

    /**
     * Creates a new custom identity record, validating all provided fields and deterministically
     * auto-populating any omitted person-bound fields (plus default portrait & cursive signature
     * unless explicitly cleared).
     */
    suspend fun createIdentity(req: UpsertIdentityRequestDto): AdminIdentityDto {
        val today = clock.now().toLocalDateTime(TimeZone.UTC).date
        val profile = buildValidatedProfile(req, today)
        val validatedPortrait = req.portraitBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("portrait", it)
        }
        val validatedSignature = req.signatureBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("signature", it)
        }
        val explicitId = req.id?.trim()?.takeIf { it.isNotEmpty() }
        if (explicitId != null) {
            require(ID_REGEX.matches(explicitId)) {
                "Identity id must match [a-zA-Z0-9_-]{1,64}"
            }
        }

        val (portraitRes, portraitB64, portraitMime) = when {
            validatedPortrait != null -> Triple(null, validatedPortrait.first, validatedPortrait.second)
            req.clearPortrait -> Triple(null, null, "image/jpeg")
            else -> Triple(if (profile.sex == 2) "female_sample.jpg" else "male_sample.jpg", null, "image/jpeg")
        }
        val (signatureB64, signatureMime) = when {
            validatedSignature != null -> validatedSignature
            req.clearSignature -> null to "image/jpeg"
            else -> {
                val generated = withContext(Dispatchers.Default) {
                    generateDefaultSignatureJpeg("${profile.givenName} ${profile.familyName}")
                }
                generated.toBase64() to "image/jpeg"
            }
        }

        val created = mutex.withLock {
            val customCount = identities.values.count { !it.builtIn }
            require(customCount < MAX_CUSTOM_IDENTITIES) {
                "Maximum number of custom identities ($MAX_CUSTOM_IDENTITIES) reached"
            }
            val resolvedId = if (explicitId != null) {
                if (identities.keys.any { it.equals(explicitId, ignoreCase = true) }) {
                    throw DuplicateIdentityException("Identity '$explicitId' already exists")
                }
                explicitId
            } else {
                generateUniqueIdentityIdLocked(profile.givenName, profile.familyName)
            }
            val record = IdentityRecord(
                id = resolvedId,
                builtIn = false,
                portraitResource = portraitRes,
                portraitBase64 = portraitB64,
                portraitMediaType = portraitMime,
                signatureResource = null,
                signatureBase64 = signatureB64,
                signatureMediaType = signatureMime,
                profile = profile,
            )
            val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), record).encodeToByteArray())
            require(encoded.size <= MAX_IDENTITY_JSON_BYTES) {
                "Identity record exceeds maximum size of $MAX_IDENTITY_JSON_BYTES bytes"
            }
            table.insert(key = resolvedId, data = encoded)
            identities[resolvedId] = record
            clearImageCachesLocked(resolvedId)
            record
        }
        return toAdminDto(created)
    }

    /**
     * Updates an existing non-built-in identity record. Preserves existing portrait and signature
     * unless replaced or explicitly cleared via [UpsertIdentityRequestDto.clearPortrait] /
     * [UpsertIdentityRequestDto.clearSignature].
     */
    suspend fun updateIdentity(existingId: String, req: UpsertIdentityRequestDto): AdminIdentityDto {
        val today = clock.now().toLocalDateTime(TimeZone.UTC).date
        val profile = buildValidatedProfile(req, today)
        val newPortrait = req.portraitBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("portrait", it)
        }
        val newSignature = req.signatureBase64?.takeIf { it.isNotBlank() }?.let {
            validateAndNormalizeImage("signature", it)
        }

        val updated = mutex.withLock {
            val existing = identities[existingId]
                ?: throw IdentityNotFoundException("Identity '$existingId' not found")
            require(!existing.builtIn) { "Built-in identity '$existingId' cannot be modified" }
            val (portraitRes, portraitB64, portraitMime) = when {
                newPortrait != null -> Triple(null, newPortrait.first, newPortrait.second)
                req.clearPortrait -> Triple(null, null, "image/jpeg")
                else -> Triple(existing.portraitResource, existing.portraitBase64, existing.portraitMediaType)
            }
            val (signatureRes, signatureB64, signatureMime) = when {
                newSignature != null -> Triple(null, newSignature.first, newSignature.second)
                req.clearSignature -> Triple(null, null, "image/jpeg")
                else -> Triple(existing.signatureResource, existing.signatureBase64, existing.signatureMediaType)
            }
            val record = existing.copy(
                builtIn = false,
                portraitResource = portraitRes,
                portraitBase64 = portraitB64,
                portraitMediaType = portraitMime,
                signatureResource = signatureRes,
                signatureBase64 = signatureB64,
                signatureMediaType = signatureMime,
                profile = profile,
            )
            val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), record).encodeToByteArray())
            require(encoded.size <= MAX_IDENTITY_JSON_BYTES) {
                "Identity record exceeds maximum size of $MAX_IDENTITY_JSON_BYTES bytes"
            }
            table.update(key = existingId, data = encoded)
            identities[existingId] = record
            clearImageCachesLocked(existingId)
            record
        }
        return toAdminDto(updated)
    }

    private fun generateUniqueIdentityIdLocked(given: String, family: String): String {
        val rawSlug = "${given}_${family}"
            .lowercase()
            .replace(Regex("[^a-z0-9]+"), "_")
            .trim('_')
            .take(48)
            .trim('_')
        val base = if (rawSlug.isEmpty()) {
            "identity_${UUID.randomUUID().toString().replace("-", "").take(8)}"
        } else {
            rawSlug
        }
        if (identities.keys.none { it.equals(base, ignoreCase = true) }) {
            return base
        }
        var suffix = 2
        while (identities.keys.any { it.equals("${base}_$suffix", ignoreCase = true) }) {
            suffix++
        }
        return "${base}_$suffix"
    }

    /**
     * Returns the [IdentityRecord] for [id], or `null` if unknown.
     */
    suspend fun getIdentity(id: String): IdentityRecord? = mutex.withLock {
        identities[id]
    }

    /**
     * Inserts or updates an identity record directly.
     */
    suspend fun putIdentity(record: IdentityRecord) {
        require(ID_REGEX.matches(record.id)) {
            "Identity id must match [a-zA-Z0-9_-]{1,64}"
        }
        val encoded = ByteString(json.encodeToString(IdentityRecord.serializer(), record).encodeToByteArray())
        require(encoded.size <= MAX_IDENTITY_JSON_BYTES) {
            "Identity record exceeds maximum size of $MAX_IDENTITY_JSON_BYTES bytes"
        }
        mutex.withLock {
            if (identities.containsKey(record.id)) {
                table.update(key = record.id, data = encoded)
            } else {
                table.insert(key = record.id, data = encoded)
            }
            identities[record.id] = record
            clearImageCachesLocked(record.id)
        }
    }

    /**
     * Deletes a non-built-in identity record.
     */
    suspend fun deleteIdentity(id: String) {
        mutex.withLock {
            val existing = identities[id] ?: throw IdentityNotFoundException("Identity '$id' not found")
            require(!existing.builtIn) { "Built-in identity '$id' cannot be deleted" }
            table.delete(key = id)
            identities.remove(id)
            clearImageCachesLocked(id)
        }
    }

    /**
     * Returns the exact raw portrait bytes and MIME type for [identityId] (preserving raw
     * JPEG2000 `.jp2` bytes verbatim without re-encoding).
     */
    suspend fun getPortraitRaw(identityId: String): Pair<ByteString, String>? =
        loadRawImage(
            identityId = identityId,
            cache = rawPortraitCache,
            base64Selector = { it.portraitBase64 },
            resourceSelector = { it.portraitResource },
            mimeSelector = { it.portraitMediaType },
        )

    /**
     * Returns browser-renderable preview bytes for [identityId]'s portrait.
     */
    suspend fun getPortraitPreview(identityId: String): DecodedImagePreview? =
        loadImagePreview(
            identityId = identityId,
            cache = previewPortraitCache,
            rawLoader = { getPortraitRaw(identityId) },
        )

    /**
     * Returns the exact raw signature / usual mark bytes and MIME type for [identityId].
     */
    suspend fun getSignatureRaw(identityId: String): Pair<ByteString, String>? =
        loadRawImage(
            identityId = identityId,
            cache = rawSignatureCache,
            base64Selector = { it.signatureBase64 },
            resourceSelector = { it.signatureResource },
            mimeSelector = { it.signatureMediaType },
        )

    /**
     * Returns browser-renderable preview bytes for [identityId]'s signature / usual mark.
     */
    suspend fun getSignaturePreview(identityId: String): DecodedImagePreview? =
        loadImagePreview(
            identityId = identityId,
            cache = previewSignatureCache,
            rawLoader = { getSignatureRaw(identityId) },
        )

    private suspend fun loadRawImage(
        identityId: String,
        cache: MutableMap<String, Pair<ByteString, String>>,
        base64Selector: (IdentityRecord) -> String?,
        resourceSelector: (IdentityRecord) -> String?,
        mimeSelector: (IdentityRecord) -> String,
    ): Pair<ByteString, String>? {
        mutex.withLock {
            cache[identityId]?.let { return it }
            val record = identities[identityId] ?: return null
            val b64 = base64Selector(record)
            val resName = resourceSelector(record)
            val fallbackMime = mimeSelector(record)
            val loaded = when {
                b64 != null -> {
                    val bytes = b64.fromBase64()
                    val mime = detectSupportedImageMime(bytes.toByteArray()) ?: fallbackMime
                    bytes to mime
                }
                resName != null -> {
                    require(SAFE_RESOURCE_NAME.matches(resName)) { "Invalid image resource name" }
                    val stream = SystemOfRecordStore::class.java
                        .getResourceAsStream("$IDENTITIES_RESOURCE_DIR/$resName")
                        ?: return null
                    val raw = ByteString(stream.use { it.readAllBytes() })
                    val mime = detectSupportedImageMime(raw.toByteArray()) ?: fallbackMime
                    raw to mime
                }
                else -> return null
            }
            cache[identityId] = loaded
            return loaded
        }
    }

    private suspend fun loadImagePreview(
        identityId: String,
        cache: MutableMap<String, DecodedImagePreview>,
        rawLoader: suspend () -> Pair<ByteString, String>?,
    ): DecodedImagePreview? {
        mutex.withLock {
            cache[identityId]?.let { return it }
        }
        val (raw, mime) = rawLoader() ?: return null
        val preview = if (isJpeg2000Mime(mime)) {
            decodeJpeg2000Preview(raw)
        } else {
            DecodedImagePreview(mediaType = mime, bytes = raw)
        }
        mutex.withLock {
            cache[identityId] = preview
        }
        return preview
    }

    companion object {
        const val MAX_IMAGE_BYTES = 2 * 1024 * 1024
        const val MAX_CUSTOM_IDENTITIES = 200
        private const val MAX_PREVIEW_DIMENSION = 2048
        private const val MAX_IDENTITY_JSON_BYTES = 6 * 1024 * 1024
        private const val MAX_NAME_LENGTH = 128
        private const val MAX_FIELD_LENGTH = 256
        private const val MAX_NATIONALITIES = 10
        private const val IDENTITIES_RESOURCE_DIR = "/issuer/identities"
        private const val DEFAULT_IDENTITIES_RESOURCE = "$IDENTITIES_RESOURCE_DIR/default_identities.json"
        private const val SIGNATURE_FONT_RESOURCE = "/issuer/fonts/OpenSans-Regular.ttf"
        private val ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,64}$")
        private val SAFE_RESOURCE_NAME = Regex("^[a-zA-Z0-9._-]{1,64}$")
        private val ALLOWED_SEX_CODES = setOf(0, 1, 2, 9)
        private val ALLOWED_ORGAN_DONOR_CODES = setOf(0, 1)
        private val JP2_SIGNATURE = byteArrayOf(
            0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87.toByte(), 0x0A,
        )
        private val J2K_SOC_SIGNATURE = byteArrayOf(0xFF.toByte(), 0x4F, 0xFF.toByte(), 0x51)

        private val json = Json { ignoreUnknownKeys = false }

        private val tableSpec = StorageTableSpec(
            name = "issuer_identities",
            supportPartitions = false,
            supportExpiration = false,
        )

        private val cachedSignatureFont: Font by lazy {
            val bytes = SystemOfRecordStore::class.java
                .getResourceAsStream(SIGNATURE_FONT_RESOURCE)
                ?.use { it.readAllBytes() }
                ?: error("Missing font resource $SIGNATURE_FONT_RESOURCE")
            Font.createFont(Font.TRUETYPE_FONT, ByteArrayInputStream(bytes))
        }

        /**
         * Pure 32-bit FNV-1a hash matching the web frontend's `fnv1a32` implementation so
         * auto-populated default previews in `/admin` match persisted server values exactly.
         */
        internal fun fnv1a32(input: String): UInt {
            var h = 0x811c9dc5u
            for (b in input.encodeToByteArray()) {
                h = (h xor (b.toInt() and 0xFF).toUInt()) * 0x01000193u
            }
            return h
        }

        /**
         * Deterministically computes a complete default person-only [IdentityProfile] from the
         * identity's core name and birth date.
         */
        fun computeDefaultProfile(
            givenName: String,
            familyName: String,
            birthDate: String,
            sex: Int? = null,
            addressCountry: String? = null,
            today: LocalDate = Clock.System.now().toLocalDateTime(TimeZone.UTC).date,
        ): IdentityProfile {
            val given = givenName.trim()
            val family = familyName.trim()
            val dob = birthDate.trim()
            val h = fnv1a32("${given.lowercase()}|${family.lowercase()}|$dob")
            val digits4 = (h % 10_000u).toString().padStart(4, '0')
            val year4 = dob.take(4).takeIf { it.length == 4 && it.all(Char::isDigit) } ?: "1990"
            val effectiveCountry = addressCountry?.trim()?.takeIf { it.isNotEmpty() }?.uppercase() ?: "US"
            val todayStr = today.toString()

            return IdentityProfile(
                givenName = given,
                familyName = family,
                birthDate = dob,
                sex = sex ?: 0,
                birthPlace = "Sample City, ZZ",
                nationality = listOf(effectiveCountry),
                personIdentifier = "$year4-$digits4",
                portraitCaptureDate = todayStr,
                address = IdentityAddress(
                    formatted = "123 Sample Street, Sample City, CA 90210, US",
                    street = "Sample Street",
                    houseNumber = "123",
                    locality = "Sample City",
                    region = "CA",
                    postalCode = "90210",
                    country = "US",
                    usCountyCode = "037",
                ),
                height = 172,
                weight = 70,
                eyeColour = "brown",
                hairColour = "brown",
                organDonor = 1,
            )
        }

        private fun requireOptionalText(label: String, value: String?): String? {
            val trimmed = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            require(trimmed.length <= MAX_FIELD_LENGTH) {
                "$label must be at most $MAX_FIELD_LENGTH characters"
            }
            return trimmed
        }

        private fun requireIsoDate(label: String, raw: String): String {
            val trimmed = raw.trim()
            try {
                LocalDate.parse(trimmed)
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("$label must be a valid ISO-8601 date (YYYY-MM-DD)")
            }
            return trimmed
        }

        private fun requireOptionalIsoDate(label: String, raw: String?): String? {
            val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            return requireIsoDate(label, trimmed)
        }

        private fun formatAddress(addr: IdentityAddress): String {
            val streetLine = listOfNotNull(
                addr.houseNumber.takeIf { it.isNotBlank() },
                addr.street.takeIf { it.isNotBlank() },
            ).joinToString(" ").let { line ->
                if (addr.unit.isNotBlank()) {
                    listOf(line, "Apt ${addr.unit}").filter { it.isNotBlank() }.joinToString(", ")
                } else line
            }
            val cityStateZip = buildString {
                if (addr.locality.isNotBlank()) append(addr.locality)
                val regionZip = listOfNotNull(
                    addr.region.takeIf { it.isNotBlank() },
                    addr.postalCode.takeIf { it.isNotBlank() },
                ).joinToString(" ")
                if (regionZip.isNotEmpty()) {
                    if (isNotEmpty()) append(", ")
                    append(regionZip)
                }
            }
            return listOf(streetLine, cityStateZip, addr.country)
                .filter { it.isNotBlank() }
                .joinToString(", ")
        }

        private fun buildValidatedProfile(req: UpsertIdentityRequestDto, today: LocalDate): IdentityProfile {
            val givenName = req.givenName.trim()
            val familyName = req.familyName.trim()
            require(givenName.length in 1..MAX_NAME_LENGTH) {
                "given_name must be between 1 and $MAX_NAME_LENGTH characters"
            }
            require(familyName.length in 1..MAX_NAME_LENGTH) {
                "family_name must be between 1 and $MAX_NAME_LENGTH characters"
            }
            val birthDate = requireIsoDate("birth_date", req.birthDate)

            val rawAddr = req.address
            val addrProvided = rawAddr != null && listOf(
                rawAddr.formatted,
                rawAddr.street,
                rawAddr.houseNumber,
                rawAddr.unit,
                rawAddr.locality,
                rawAddr.region,
                rawAddr.postalCode,
                rawAddr.country,
                rawAddr.usCountyCode,
            ).any { it.isNotBlank() }

            val defaults = computeDefaultProfile(
                givenName = givenName,
                familyName = familyName,
                birthDate = birthDate,
                sex = req.sex,
                addressCountry = rawAddr?.country,
                today = today,
            )

            val sex = req.sex ?: defaults.sex
            if (sex != null) {
                require(sex in ALLOWED_SEX_CODES) {
                    "sex must be one of 0 (not known), 1 (male), 2 (female), or 9 (not applicable)"
                }
            }

            val nationalities = req.nationality?.map { it.trim() }?.filter { it.isNotEmpty() }
                ?.takeIf { it.isNotEmpty() }
                ?: defaults.nationality
            require(nationalities.size <= MAX_NATIONALITIES) {
                "At most $MAX_NATIONALITIES nationalities are supported"
            }
            for (nat in nationalities) {
                require(nat.length in 2..32) {
                    "Each nationality entry must be between 2 and 32 characters"
                }
            }

            val address = if (!addrProvided) {
                defaults.address
            } else {
                val cleaned = IdentityAddress(
                    formatted = requireOptionalText("address.formatted", rawAddr.formatted).orEmpty(),
                    street = requireOptionalText("address.street", rawAddr.street).orEmpty(),
                    houseNumber = requireOptionalText("address.house_number", rawAddr.houseNumber).orEmpty(),
                    unit = requireOptionalText("address.unit", rawAddr.unit).orEmpty(),
                    locality = requireOptionalText("address.locality", rawAddr.locality).orEmpty(),
                    region = requireOptionalText("address.region", rawAddr.region).orEmpty(),
                    postalCode = requireOptionalText("address.postal_code", rawAddr.postalCode).orEmpty(),
                    country = requireOptionalText("address.country", rawAddr.country).orEmpty(),
                    usCountyCode = requireOptionalText("address.us_county_code", rawAddr.usCountyCode).orEmpty(),
                )
                cleaned.copy(
                    formatted = cleaned.formatted.ifBlank { formatAddress(cleaned) }
                )
            }

            val height = req.height ?: defaults.height
            if (height != null) {
                require(height in 30..300) { "height must be between 30 and 300 cm" }
            }
            val weight = req.weight ?: defaults.weight
            if (weight != null) {
                require(weight in 1..500) { "weight must be between 1 and 500 kg" }
            }
            val organDonor = req.organDonor ?: defaults.organDonor
            if (organDonor != null) {
                require(organDonor in ALLOWED_ORGAN_DONOR_CODES) { "organ_donor must be 0 or 1" }
            }

            return IdentityProfile(
                givenName = givenName,
                familyName = familyName,
                birthDate = birthDate,
                sex = sex,
                birthPlace = requireOptionalText("birth_place", req.birthPlace) ?: defaults.birthPlace,
                nationality = nationalities,
                personIdentifier = requireOptionalText("person_identifier", req.personIdentifier)
                    ?: defaults.personIdentifier,
                portraitCaptureDate = requireOptionalIsoDate("portrait_capture_date", req.portraitCaptureDate)
                    ?: defaults.portraitCaptureDate,
                givenNameUnicode = requireOptionalText("given_name_unicode", req.givenNameUnicode).orEmpty(),
                familyNameUnicode = requireOptionalText("family_name_unicode", req.familyNameUnicode).orEmpty(),
                address = address,
                height = height,
                weight = weight,
                eyeColour = requireOptionalText("eye_colour", req.eyeColour) ?: defaults.eyeColour,
                hairColour = requireOptionalText("hair_colour", req.hairColour) ?: defaults.hairColour,
                organDonor = organDonor,
            )
        }

        private fun generateDefaultSignatureJpeg(fullName: String): ByteString {
            val label = fullName.trim().ifEmpty { "Signature" }.take(64)
            val width = 360
            val height = 130
            val image = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
            val g = image.createGraphics()
            try {
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
                g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
                g.color = Color.WHITE
                g.fillRect(0, 0, width, height)

                g.color = Color(0x16, 0x20, 0x3A)
                var fontSize = when {
                    label.length > 26 -> 26f
                    label.length > 18 -> 32f
                    else -> 38f
                }
                var font = cachedSignatureFont.deriveFont(Font.ITALIC, fontSize)
                while (fontSize > 16f && g.getFontMetrics(font).stringWidth(label) > width - 36) {
                    fontSize -= 2f
                    font = cachedSignatureFont.deriveFont(Font.ITALIC, fontSize)
                }
                val fm = g.getFontMetrics(font)
                val tx = AffineTransform.getTranslateInstance(width / 2.0, height / 2.0)
                tx.concatenate(AffineTransform.getShearInstance(-0.24, -0.03))
                g.transform = tx
                g.font = font
                g.drawString(label, -fm.stringWidth(label) / 2f, (fm.ascent - fm.descent) / 2f)
            } finally {
                g.dispose()
            }

            val writer = ImageIO.getImageWritersByFormatName("JPEG").next()
            try {
                val param = writer.defaultWriteParam
                if (param.canWriteCompressed()) {
                    param.compressionMode = ImageWriteParam.MODE_EXPLICIT
                    param.compressionQuality = 0.90f
                }
                val out = ByteArrayOutputStream()
                ImageIO.createImageOutputStream(out).use { ios ->
                    writer.output = ios
                    writer.write(null, IIOImage(image, null, null), param)
                }
                return ByteString(out.toByteArray())
            } finally {
                writer.dispose()
            }
        }

        private fun validateAndNormalizeImage(label: String, rawBase64: String): Pair<String, String> {
            val maxB64Len = (MAX_IMAGE_BYTES * 4) / 3 + 16
            require(rawBase64.length <= maxB64Len) {
                "Image '$label' exceeds maximum size of $MAX_IMAGE_BYTES bytes"
            }
            val cleaned = rawBase64.filterNot { it.isWhitespace() }
            val bytes = try {
                cleaned.fromBase64()
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid base64 image data for '$label'", e)
            }
            require(bytes.size in 4..MAX_IMAGE_BYTES) {
                "Image '$label' must be between 4 and $MAX_IMAGE_BYTES bytes"
            }
            val mime = detectSupportedImageMime(bytes.toByteArray())
                ?: throw IllegalArgumentException(
                    "Unsupported image format for '$label' (expected JPEG, PNG, WebP, or JPEG2000 .jp2/.j2k)"
                )
            if (isJpeg2000Mime(mime)) {
                decodeJpeg2000Preview(bytes)
            }
            return bytes.toBase64() to mime
        }

        /** Returns `true` if [mime] represents a JPEG2000 image container or codestream. */
        fun isJpeg2000Mime(mime: String): Boolean =
            mime.lowercase() in setOf("image/jp2", "image/j2k", "image/jpx", "image/jpm")

        /**
         * Detects a supported credential image MIME type from magic bytes (JPEG, PNG, WebP, JP2, J2K).
         */
        fun detectSupportedImageMime(bytes: ByteArray): String? {
            if (bytes.size >= 3 &&
                (bytes[0].toInt() and 0xFF) == 0xFF &&
                (bytes[1].toInt() and 0xFF) == 0xD8 &&
                (bytes[2].toInt() and 0xFF) == 0xFF
            ) {
                return "image/jpeg"
            }
            if (bytes.size >= 8 &&
                (bytes[0].toInt() and 0xFF) == 0x89 &&
                (bytes[1].toInt() and 0xFF) == 0x50 &&
                (bytes[2].toInt() and 0xFF) == 0x4E &&
                (bytes[3].toInt() and 0xFF) == 0x47 &&
                (bytes[4].toInt() and 0xFF) == 0x0D &&
                (bytes[5].toInt() and 0xFF) == 0x0A &&
                (bytes[6].toInt() and 0xFF) == 0x1A &&
                (bytes[7].toInt() and 0xFF) == 0x0A
            ) {
                return "image/png"
            }
            if (bytes.size >= 12 &&
                bytes[0] == 'R'.code.toByte() &&
                bytes[1] == 'I'.code.toByte() &&
                bytes[2] == 'F'.code.toByte() &&
                bytes[3] == 'F'.code.toByte() &&
                bytes[8] == 'W'.code.toByte() &&
                bytes[9] == 'E'.code.toByte() &&
                bytes[10] == 'B'.code.toByte() &&
                bytes[11] == 'P'.code.toByte()
            ) {
                return "image/webp"
            }
            if (bytes.size >= JP2_SIGNATURE.size &&
                JP2_SIGNATURE.indices.all { bytes[it] == JP2_SIGNATURE[it] }
            ) {
                return "image/jp2"
            }
            if (bytes.size >= J2K_SOC_SIGNATURE.size &&
                J2K_SOC_SIGNATURE.indices.all { bytes[it] == J2K_SOC_SIGNATURE[it] }
            ) {
                return "image/j2k"
            }
            return null
        }

        /**
         * Decodes a JPEG2000 (`.jp2`/`.j2k`) image into a PNG preview using `:multipaz-jpeg2000`.
         */
        fun decodeJpeg2000Preview(rawBytes: ByteString): DecodedImagePreview {
            require(rawBytes.size in 4..MAX_IMAGE_BYTES) {
                "JPEG2000 image size must be between 4 and $MAX_IMAGE_BYTES bytes"
            }
            val mime = detectSupportedImageMime(rawBytes.toByteArray())
            require(mime != null && isJpeg2000Mime(mime)) {
                "Input bytes do not match a valid JPEG2000 (.jp2/.j2k) signature"
            }
            val image = try {
                decodeJpeg2000ToBufferedImage(rawBytes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("Failed to decode JPEG2000 image: ${e.message}", e)
            } ?: throw IllegalArgumentException("Failed to decode JPEG2000 image")
            require(image.width in 1..MAX_PREVIEW_DIMENSION && image.height in 1..MAX_PREVIEW_DIMENSION) {
                "Decoded JPEG2000 dimensions (${image.width}x${image.height}) exceed preview limit"
            }
            val out = ByteArrayOutputStream()
            val ok = ImageIO.write(image, "png", out)
            require(ok) { "Failed to encode PNG preview for JPEG2000 image" }
            return DecodedImagePreview(mediaType = "image/png", bytes = ByteString(out.toByteArray()))
        }

        /**
         * Initializes a [SystemOfRecordStore] backed by [storage], seeding the 7 built-in personas
         * if absent.
         */
        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
        ): SystemOfRecordStore {
            val table = storage.getTable(tableSpec)
            val store = SystemOfRecordStore(table = table, clock = clock)
            store.loadAllAndSeed()
            return store
        }
    }
}
