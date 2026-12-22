@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.plus
import kotlinx.datetime.toLocalDateTime
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.AgeVerification
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwt
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.DigitalPaymentCredential
import org.multipaz.utopia.knowntypes.DigitalPaymentCredentialSdJwt
import org.multipaz.utopia.knowntypes.Loyalty
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import org.multipaz.utopia.knowntypes.addUtopiaTypes
import kotlin.random.Random
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Registry of known non-delegating mdoc transaction types used for default MSO `keyAuthorizations`.
 */
internal object KnownMdocTransactions {
    private val repository: DocumentTypeRepository by lazy {
        DocumentTypeRepository().apply {
            addKnownTypes()
            addUtopiaTypes()
        }
    }

    val all: List<KnownMdocTransactionDto> by lazy {
        repository.transactionTypes
            .filter { !it.delegates }
            .sortedBy { it.displayName }
            .map { tx ->
                KnownMdocTransactionDto(
                    identifier = tx.identifier,
                    displayName = tx.displayName,
                    openId4VpNamespace = tx.openId4VpMdocResponseNamespace,
                )
            }
    }

    fun defaultKeyAuthorizations(supportsPortraitEquivalence: Boolean): KeyAuthorizationsDto {
        val namespaces = (listOf(ISO_18013_TRANSACTION_DATA_NAMESPACE) + all.map { it.openId4VpNamespace })
            .distinct()
        val dataElements = if (supportsPortraitEquivalence) {
            mapOf(ISO_23220_5_CHV_1_NAMESPACE to listOf(ISO_23220_5_CHV_1_DATA_ELEMENT))
        } else {
            emptyMap()
        }
        return KeyAuthorizationsDto(
            namespaces = namespaces,
            dataElements = dataElements,
        )
    }
}

/**
 * Minted wire credential payload produced by a [ToolsCredentialFactory].
 */
data class MintedCredentialResult(
    val credential: String,
    val creation: Instant,
    val expiration: Instant,
)

/**
 * Factory interface for each OpenID4VCI credential configuration served by `/issuer`.
 */
interface ToolsCredentialFactory {
    val configurationId: String
    val scope: String
    val format: CredentialFormat
    val docTypeOrVct: String
    val name: String
    val logoAsset: String
    val documentType: DocumentType

    /** Whether this credential configuration defaults to keyless mode (no device key binding). */
    val defaultKeyless: Boolean get() = false

    /** Whether this credential configuration may be toggled into keyless mode. */
    val supportsKeyless: Boolean get() = true

    /** Default OpenID4VCI proof and key-attestation policy for this configuration. */
    val defaultProofPolicy: ResolvedProofPolicy
        get() = ResolvedProofPolicy.defaultResolvedFor(defaultKeyless)

    /** OpenID4VCI `cryptographic_binding_methods_supported` entry when issued key-bound. */
    val keyBoundBindingMethod: String
        get() = if (format is CredentialFormat.Mdoc) "cose_key" else "jwk"

    val cryptographicBindingMethods: List<String>
        get() = if (defaultKeyless) emptyList() else listOf(keyBoundBindingMethod)

    /** Whether this credential defaults to keyless (no proof-of-possession or key binding). */
    val isKeyless: Boolean get() = defaultKeyless

    /** Whether provisioning this credential requires selecting a System of Record identity. */
    val requiresIdentity: Boolean get() = true

    /** Whether this credential supports ISO/IEC 18013-5 MSO `deviceKeyInfo.keyAuthorizations`. */
    val supportsKeyAuthorizations: Boolean get() = format is CredentialFormat.Mdoc && !isKeyless

    /** Whether this credential's docType declares ISO/IEC 23220-5 portrait image equivalence. */
    val supportsPortraitEquivalence: Boolean get() = false

    /**
     * Builds the initial wire-exact [CredentialClaimsDraft] from [identity]'s person-only
     * [IdentityProfile] (or `null` when [requiresIdentity] is `false`), synthesizing
     * sane/randomized defaults for document-specific fields.
     */
    suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random = Random.Default,
        proofPolicyOverride: ResolvedProofPolicy? = null,
    ): CredentialClaimsDraft

    /**
     * Recomputes derived age claims inside [groups] when `derivedAgeAutoSync` is enabled.
     */
    fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {}

    /**
     * Mints a signed ISO mdoc (base64url `IssuerSigned`) or compact SD-JWT VC from a validated
     * [ResolvedCredentialDraft].
     */
    suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile = resolvedDraft.cryptoOptions.primary,
        revocationStatus: RevocationStatus? = null,
    ): MintedCredentialResult

    companion object {
        val DEFAULT_PROOF_SIGNING_ALGORITHMS = ALLOWED_PROOF_SIGNING_ALGORITHMS
    }
}

private suspend fun buildIdentityPortraitField(
    fieldId: String,
    label: String,
    mandatory: Boolean,
    identity: IdentityRecord,
    systemOfRecordStore: SystemOfRecordStore,
): ClaimFieldDto {
    val raw = systemOfRecordStore.getPortraitRaw(identity.id)
    val imageValue = raw?.let { (bytes, mime) ->
        ImageFieldValueDto(
            mediaType = mime,
            byteSize = bytes.size,
            previewUrl = "/api/issuer/identities/${identity.id}/portrait",
            unmodifiedRef = "identity_portrait:${identity.id}",
        )
    }
    return ClaimFieldDto(
        id = fieldId,
        label = label,
        type = "image",
        mandatory = mandatory,
        included = mandatory || imageValue != null,
        imageValue = imageValue,
    )
}

private suspend fun buildIdentitySignatureField(
    fieldId: String,
    label: String,
    mandatory: Boolean,
    identity: IdentityRecord,
    systemOfRecordStore: SystemOfRecordStore,
): ClaimFieldDto {
    val raw = systemOfRecordStore.getSignatureRaw(identity.id)
    val imageValue = raw?.let { (bytes, mime) ->
        ImageFieldValueDto(
            mediaType = mime,
            byteSize = bytes.size,
            previewUrl = "/api/issuer/identities/${identity.id}/signature",
            unmodifiedRef = "identity_signature:${identity.id}",
        )
    }
    return ClaimFieldDto(
        id = fieldId,
        label = label,
        type = "image",
        mandatory = mandatory,
        included = imageValue != null,
        imageValue = imageValue,
    )
}

private suspend fun signMdocIssuerSigned(
    docType: String,
    issuerNamespaces: IssuerNamespaces,
    signingKey: AsymmetricKey.X509CertifiedExplicit,
    authenticationKey: PublicKey?,
    now: Instant,
    cryptoOptions: ResolvedSigningProfile,
    revocationStatus: RevocationStatus? = null,
    keyAuthorizations: ResolvedKeyAuthorizations = ResolvedKeyAuthorizations(),
): MintedCredentialResult {
    require(signingKey.publicKey !is RsaPublicKey) {
        "RSA signing keys are not allowed for ISO mdoc credentials"
    }
    require(signingKey.algorithm == cryptoOptions.issuerSigningAlgorithm) {
        "DS signing key algorithm ${signingKey.algorithm} does not match requested ${cryptoOptions.issuerSigningAlgorithm}"
    }
    // Per ISO/IEC 18013-5 clauses 7.1 and 9.1.2.4, timestamps must not have fractional seconds.
    val timeSigned = Instant.fromEpochSeconds(now.epochSeconds, 0)
    val validFrom = timeSigned
    val validUntil = validFrom + 30.days

    val mso = MobileSecurityObject(
        version = "1.0",
        docType = docType,
        signedAt = timeSigned,
        validFrom = validFrom,
        validUntil = validUntil,
        expectedUpdate = null,
        digestAlgorithm = cryptoOptions.digestAlgorithm,
        valueDigests = issuerNamespaces.getValueDigests(cryptoOptions.digestAlgorithm),
        deviceKey = authenticationKey,
        deviceKeyAuthorizedNamespaces = if (authenticationKey != null) keyAuthorizations.namespaces else emptyList(),
        deviceKeyAuthorizedDataElements = if (authenticationKey != null) keyAuthorizations.dataElements else emptyMap(),
        revocationStatus = revocationStatus,
    )
    val taggedEncodedMso = Cbor.encode(
        Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem())))
    )
    val signatureAlgorithm = if (cryptoOptions.useLegacyCoseAlg) {
        cryptoOptions.issuerSigningAlgorithm.curve?.defaultSigningAlgorithm
            ?: throw IllegalArgumentException(
                "Algorithm ${cryptoOptions.issuerSigningAlgorithm} has no legacy COSE algorithm identifier"
            )
    } else {
        cryptoOptions.issuerSigningAlgorithm
    }
    val algId = signatureAlgorithm.coseAlgorithmIdentifier
        ?: error("DS signing algorithm $signatureAlgorithm has no COSE algorithm identifier")
    val protectedHeaders = mapOf<CoseLabel, DataItem>(
        CoseNumberLabel(Cose.COSE_LABEL_ALG) to algId.toDataItem()
    )
    val dsOnlyChain = X509CertChain(listOf(signingKey.certChain.certificates.first()))
    val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
        CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsOnlyChain.toDataItem()
    )
    val encodedIssuerAuth = Cbor.encode(
        Cose.coseSign1Sign(
            signingKey = signingKey,
            message = taggedEncodedMso,
            includeMessageInPayload = true,
            protectedHeaders = protectedHeaders,
            unprotectedHeaders = unprotectedHeaders,
        ).toDataItem()
    )
    val issuerSigned = buildCborMap {
        put("nameSpaces", issuerNamespaces.toDataItem())
        put("issuerAuth", RawCbor(encodedIssuerAuth))
    }
    return MintedCredentialResult(
        credential = Cbor.encode(issuerSigned).toBase64Url(),
        creation = validFrom,
        expiration = validUntil,
    )
}

private suspend fun signSdJwt(
    vct: String,
    claims: kotlinx.serialization.json.JsonObject,
    signingKey: AsymmetricKey.X509CertifiedExplicit,
    issuerBaseUrl: String,
    authenticationKey: PublicKey?,
    now: Instant,
    cryptoOptions: ResolvedSigningProfile,
    revocationStatus: RevocationStatus? = null,
): MintedCredentialResult {
    require(signingKey.algorithm == cryptoOptions.issuerSigningAlgorithm) {
        "DS signing key algorithm ${signingKey.algorithm} does not match requested ${cryptoOptions.issuerSigningAlgorithm}"
    }
    val validFrom = Instant.fromEpochSeconds(now.epochSeconds, 0)
    val validUntil = validFrom + 30.days
    val nonSdClaims = buildJsonObject {
        put("iss", issuerBaseUrl)
        put("vct", vct)
        put("iat", validFrom.epochSeconds)
        put("nbf", validFrom.epochSeconds)
        put("exp", validUntil.epochSeconds)
        if (revocationStatus != null) {
            put("status", revocationStatus.toJson())
        }
    }
    val sdJwt = SdJwt.create(
        issuerKey = signingKey,
        kbKey = authenticationKey,
        claims = claims,
        nonSdClaims = nonSdClaims,
        digestAlgorithm = cryptoOptions.digestAlgorithm,
    )
    return MintedCredentialResult(
        credential = sdJwt.compactSerialization,
        creation = validFrom,
        expiration = validUntil,
    )
}

private fun buildMdocNamespacesFromDraft(resolvedDraft: ResolvedCredentialDraft): IssuerNamespaces =
    buildIssuerNamespaces {
        for (group in resolvedDraft.base.groups) {
            val included = group.fields.filter { it.included }
            if (included.isEmpty()) continue
            addNamespace(group.id) {
                for (field in included) {
                    val dataItem = fieldToMdocDataItem(field, group.id, resolvedDraft.resolvedImages)
                    addDataElement(field.id, dataItem)
                }
            }
        }
    }

private fun unDistinguishingSignForCountry(country: String): String = when (country.uppercase()) {
    "US" -> "USA"
    "DE" -> "D"
    "GB" -> "GB"
    "JP" -> "J"
    "AD" -> "AND"
    "IE" -> "IRL"
    "FR" -> "F"
    "CA" -> "CDN"
    else -> "USA"
}

private fun String.nonBlank(): String? = takeIf { it.isNotBlank() }

/** 1. ISO 18013-5 mDL (`mDL`). */
class MdlCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "mDL"
    override val scope = "mDL"
    override val format = CredentialFormat.Mdoc(DrivingLicense.MDL_DOCTYPE)
    override val docTypeOrVct = DrivingLicense.MDL_DOCTYPE
    override val name = "Driver license"
    override val logoAsset = "card-mdl.jpg"
    override val supportsKeyless = false

    override val documentType = DrivingLicense.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        require(!effectiveProofPolicy.keyless) { "$configurationId does not support keyless mode" }
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val p = person.profile
        val addr = p.address
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val dobStr = p.birthDate
        val dob = LocalDate.parse(dobStr)
        val mdlNs = docType.mdocDocumentType!!.namespaces.getValue(DrivingLicense.MDL_NAMESPACE)

        val defaultStreet = addr.street.nonBlank()?.let { street ->
            buildString {
                addr.houseNumber.nonBlank()?.let { append(it).append(" ") }
                append(street)
                addr.unit.nonBlank()?.let { append(" Apt ").append(it) }
            }
        }
        val issuingCountry = addr.country.nonBlank()?.uppercase() ?: "US"
        val issuingJurisdiction = if (issuingCountry == "US") {
            addr.region.nonBlank()?.let { "US-${it.uppercase()}" }
        } else {
            addr.region.nonBlank()
        }
        val issueDateStr = today.toString()
        val expiryDateStr = today.plus(5, DateTimeUnit.YEAR).toString()

        val defaultValues = mapOf(
            "family_name" to p.familyName,
            "given_name" to p.givenName,
            "birth_date" to dobStr,
            "issue_date" to issueDateStr,
            "expiry_date" to expiryDateStr,
            "issuing_country" to issuingCountry,
            "issuing_authority" to "Utopia Department of Motor Vehicles",
            "document_number" to CredentialFieldRandomizer.generateMdlDocumentNumber(random),
            "un_distinguishing_sign" to unDistinguishingSignForCountry(issuingCountry),
            "administrative_number" to CredentialFieldRandomizer.generateAdministrativeNumber(random),
            "issuing_jurisdiction" to issuingJurisdiction,
            "sex" to p.sex?.toString(),
            "height" to p.height?.toString(),
            "weight" to p.weight?.toString(),
            "eye_colour" to p.eyeColour.nonBlank(),
            "hair_colour" to p.hairColour.nonBlank(),
            "birth_place" to p.birthPlace.nonBlank(),
            "portrait_capture_date" to p.portraitCaptureDate.nonBlank(),
            "resident_address" to addr.formatted.nonBlank(),
            "resident_street" to defaultStreet,
            "resident_city" to addr.locality.nonBlank(),
            "resident_state" to addr.region.nonBlank(),
            "resident_postal_code" to addr.postalCode.nonBlank(),
            "resident_country" to addr.country.nonBlank(),
            "given_name_national_character" to p.givenNameUnicode.nonBlank(),
            "family_name_national_character" to p.familyNameUnicode.nonBlank(),
            "nationality" to p.nationality.firstOrNull()?.nonBlank(),
            "organ_donor" to p.organDonor?.toString(),
            "age_in_years" to computeAgeYears(dob, now).toString(),
            "age_birth_year" to dob.year.toString(),
            "age_over_18" to computeAgeOver(dob, 18, now).toString(),
            "age_over_21" to computeAgeOver(dob, 21, now).toString(),
        )

        val privRows = CredentialFieldRandomizer.generateDrivingPrivileges(today, random)

        val mdlFields = mutableListOf<ClaimFieldDto>()
        val derivedIds = setOf("age_in_years", "age_birth_year", "age_over_18", "age_over_21")
        val skipIds = setOf("biometric_template_face", "domestic_driving_privileges", "expiry_date_after_validuntil")
        val randomizerByElemId = mapOf(
            "document_number" to CredentialFieldRandomizer.KIND_MDL_DOCUMENT_NUMBER,
            "administrative_number" to CredentialFieldRandomizer.KIND_MDL_ADMINISTRATIVE_NUMBER,
        )

        for ((elemId, de) in mdlNs.dataElements) {
            if (elemId in skipIds) continue
            if (elemId.startsWith("age_over_") && elemId !in derivedIds) continue
            when (elemId) {
                "portrait" -> mdlFields.add(
                    buildIdentityPortraitField(
                        fieldId = "portrait",
                        label = de.attribute.displayName,
                        mandatory = true,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
                "signature_usual_mark" -> mdlFields.add(
                    buildIdentitySignatureField(
                        fieldId = "signature_usual_mark",
                        label = de.attribute.displayName,
                        mandatory = false,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
                "driving_privileges" -> mdlFields.add(
                    ClaimFieldDto(
                        id = elemId,
                        label = de.attribute.displayName,
                        type = "driving_privileges",
                        mandatory = true,
                        included = true,
                        drivingPrivileges = privRows,
                        randomizer = CredentialFieldRandomizer.KIND_MDL_DRIVING_PRIVILEGES,
                    )
                )
                else -> {
                    val (fieldType, options) = de.attribute.type.toFieldSpec()
                    val v = defaultValues[elemId]
                    val isDerived = elemId in derivedIds
                    val mandatory = de.mandatory
                    val included = mandatory || isDerived || !v.isNullOrBlank()
                    val effectiveValue = when {
                        v != null -> v
                        fieldType == "boolean" -> "false"
                        else -> ""
                    }
                    mdlFields.add(
                        ClaimFieldDto(
                            id = elemId,
                            label = de.attribute.displayName,
                            type = fieldType,
                            mandatory = mandatory,
                            included = included,
                            derived = isDerived,
                            value = effectiveValue,
                            options = options,
                            randomizer = randomizerByElemId[elemId],
                        )
                    )
                }
            }
        }

        val aamvaNs = docType.mdocDocumentType!!.namespaces[DrivingLicense.AAMVA_NAMESPACE]
        val groups = mutableListOf(
            ClaimNamespaceGroupDto(
                id = DrivingLicense.MDL_NAMESPACE,
                label = "Namespace: ${DrivingLicense.MDL_NAMESPACE}",
                fields = mdlFields,
            )
        )
        if (aamvaNs != null && defaultValues["issuing_country"] == "US") {
            val county = addr.usCountyCode.nonBlank()
            val aamvaFields = listOfNotNull(
                aamvaNs.dataElements["resident_county"]?.let { de ->
                    ClaimFieldDto(
                        id = "resident_county",
                        label = de.attribute.displayName,
                        type = "string",
                        mandatory = false,
                        included = county != null,
                        value = county.orEmpty(),
                    )
                },
                aamvaNs.dataElements["DHS_compliance"]?.let { de ->
                    val (ft, opts) = de.attribute.type.toFieldSpec()
                    ClaimFieldDto(
                        id = "DHS_compliance",
                        label = de.attribute.displayName,
                        type = ft,
                        mandatory = false,
                        included = true,
                        value = "F",
                        options = opts,
                    )
                },
                aamvaNs.dataElements["EDL_credential"]?.let { de ->
                    val (ft, opts) = de.attribute.type.toFieldSpec()
                    ClaimFieldDto(
                        id = "EDL_credential",
                        label = de.attribute.displayName,
                        type = ft,
                        mandatory = false,
                        included = false,
                        value = "1",
                        options = opts,
                    )
                },
            )
            groups.add(
                ClaimNamespaceGroupDto(
                    id = DrivingLicense.AAMVA_NAMESPACE,
                    label = "Namespace: ${DrivingLicense.AAMVA_NAMESPACE}",
                    fields = aamvaFields,
                )
            )
        }

        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = groups,
            supportsKeyAuthorizations = true,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence),
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[DrivingLicense.MDL_NAMESPACE] ?: return
        ns["age_in_years"]?.let { ns["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        ns["age_birth_year"]?.let { ns["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        ns["age_over_18"]?.let { ns["age_over_18"] = it.copy(value = computeAgeOver(birthDate, 18, now).toString()) }
        ns["age_over_21"]?.let { ns["age_over_21"] = it.copy(value = computeAgeOver(birthDate, 21, now).toString()) }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        requireNotNull(authenticationKey) { "mDL requires a key-binding public key" }
        val namespaces = buildMdocNamespacesFromDraft(resolvedDraft)
        return signMdocIssuerSigned(
            docTypeOrVct,
            namespaces,
            signingKey,
            authenticationKey,
            now,
            signingProfile,
            revocationStatus,
            resolvedDraft.keyAuthorizations,
        )
    }
}

/** ISO/IEC 23220-4 PhotoID ISO mdoc (`photo_id`), omitting ICAO eMRTD data groups for now. */
class PhotoIdCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "photo_id"
    override val scope = "photo_id"
    override val format = CredentialFormat.Mdoc(PhotoID.PHOTO_ID_DOCTYPE)
    override val docTypeOrVct = PhotoID.PHOTO_ID_DOCTYPE
    override val name = "Photo ID"
    override val logoAsset = "card-photoid.jpg"

    override val documentType = PhotoID.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null
    private val ageThresholds = listOf(13, 15, 16, 18, 21, 23, 25, 27, 28, 40, 60, 65, 67)
    private val derivedIds = setOf("age_in_years", "age_birth_year") +
        ageThresholds.map { "age_over_${it.toString().padStart(2, '0')}" }.toSet()

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val p = person.profile
        val addr = p.address
        val dobStr = p.birthDate
        val dob = LocalDate.parse(dobStr)
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val namespaces = docType.mdocDocumentType!!.namespaces
        val isoNs = namespaces.getValue(PhotoID.ISO_23220_2_NAMESPACE)
        val photoIdNs = namespaces.getValue(PhotoID.PHOTO_ID_NAMESPACE)

        val isoDefaults = buildMap<String, String?> {
            put("family_name", p.familyName)
            put("family_name_viz", p.familyNameUnicode.nonBlank())
            put("given_name", p.givenName)
            put("given_name_viz", p.givenNameUnicode.nonBlank())
            put("birth_date", dobStr)
            put("issue_date", today.toString())
            put("expiry_date", today.plus(5, DateTimeUnit.YEAR).toString())
            put("issuing_authority", "Republic of Utopia")
            put("issuing_country", "ZZ")
            put("age_in_years", computeAgeYears(dob, now).toString())
            put("age_birth_year", dob.year.toString())
            for (age in ageThresholds) {
                put("age_over_${age.toString().padStart(2, '0')}", computeAgeOver(dob, age, now).toString())
            }
            put("portrait_capture_date", p.portraitCaptureDate.nonBlank())
            put("birthplace", p.birthPlace.nonBlank())
            put("resident_address", addr.formatted.nonBlank())
            put("resident_city", addr.locality.nonBlank())
            put("resident_postal_code", addr.postalCode.nonBlank())
            put("resident_country", addr.country.nonBlank()?.uppercase())
            put("sex", p.sex?.toString())
            put("nationality", p.nationality.firstOrNull()?.nonBlank()?.uppercase())
            put("document_number", CredentialFieldRandomizer.generatePhotoIdDocumentNumber(random))
            put("issuing_subdivision", addr.region.nonBlank())
        }

        val isoFields = mutableListOf<ClaimFieldDto>()
        for ((elemId, de) in isoNs.dataElements) {
            if (elemId.startsWith("age_over_") && elemId !in derivedIds) continue
            if (elemId == "portrait") {
                isoFields.add(
                    buildIdentityPortraitField(
                        fieldId = "portrait",
                        label = de.attribute.displayName,
                        mandatory = de.mandatory,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
            } else {
                val (fieldType, options) = de.attribute.type.toFieldSpec()
                val v = isoDefaults[elemId]
                val isDerived = elemId in derivedIds
                val included = de.mandatory || isDerived || !v.isNullOrBlank()
                isoFields.add(
                    ClaimFieldDto(
                        id = elemId,
                        label = de.attribute.displayName,
                        type = fieldType,
                        mandatory = de.mandatory,
                        included = included,
                        derived = isDerived,
                        value = v ?: if (fieldType == "boolean") "false" else "",
                        options = options,
                        randomizer = if (elemId == "document_number") {
                            CredentialFieldRandomizer.KIND_PHOTO_ID_DOCUMENT_NUMBER
                        } else {
                            null
                        },
                    )
                )
            }
        }

        val photoIdDefaults = mapOf(
            "person_id" to p.personIdentifier.nonBlank(),
            "administrative_number" to CredentialFieldRandomizer.generateAdministrativeNumber(random),
            "resident_street" to addr.street.nonBlank(),
            "resident_house_number" to addr.houseNumber.nonBlank(),
            "resident_state" to addr.region.nonBlank(),
        )
        val photoIdFields = photoIdNs.dataElements.map { (elemId, de) ->
            val (fieldType, options) = de.attribute.type.toFieldSpec()
            val v = photoIdDefaults[elemId]
            ClaimFieldDto(
                id = elemId,
                label = de.attribute.displayName,
                type = fieldType,
                mandatory = de.mandatory,
                included = de.mandatory || !v.isNullOrBlank(),
                value = v ?: if (fieldType == "boolean") "false" else "",
                options = options,
                randomizer = if (elemId == "administrative_number") {
                    CredentialFieldRandomizer.KIND_MDL_ADMINISTRATIVE_NUMBER
                } else {
                    null
                },
            )
        }

        // Intentionally omit PhotoID.DATAGROUPS_NAMESPACE (org.iso.23220.datagroups.1) for now.
        val effectiveSupportsKeyAuth = !effectiveProofPolicy.keyless
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = PhotoID.ISO_23220_2_NAMESPACE,
                    label = "Namespace: ${PhotoID.ISO_23220_2_NAMESPACE}",
                    fields = isoFields,
                ),
                ClaimNamespaceGroupDto(
                    id = PhotoID.PHOTO_ID_NAMESPACE,
                    label = "Namespace: ${PhotoID.PHOTO_ID_NAMESPACE}",
                    fields = photoIdFields,
                ),
            ),
            supportsKeyAuthorizations = effectiveSupportsKeyAuth,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = if (effectiveSupportsKeyAuth) {
                KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence)
            } else {
                null
            },
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[PhotoID.ISO_23220_2_NAMESPACE] ?: return
        ns["age_in_years"]?.let { ns["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        ns["age_birth_year"]?.let { ns["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        for (age in ageThresholds) {
            val key = "age_over_${age.toString().padStart(2, '0')}"
            ns[key]?.let { ns[key] = it.copy(value = computeAgeOver(birthDate, age, now).toString()) }
        }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "photo_id requires a key-binding public key" }
        }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            effectiveKey,
            now,
            signingProfile,
            revocationStatus,
            if (effectiveKey != null) resolvedDraft.keyAuthorizations else ResolvedKeyAuthorizations(),
        )
    }
}

/** 2. EU Personal ID ISO mdoc (`pid_mdoc`). */
class MdocPidCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "pid_mdoc"
    override val scope = "core"
    override val format = CredentialFormat.Mdoc(EUPersonalID.EUPID_DOCTYPE)
    override val docTypeOrVct = EUPersonalID.EUPID_DOCTYPE
    override val name = "Personal ID"
    override val logoAsset = "card-pid.jpg"

    override val documentType = EUPersonalID.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val p = person.profile
        val addr = p.address
        val dobStr = p.birthDate
        val dob = LocalDate.parse(dobStr)
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val pidNs = docType.mdocDocumentType!!.namespaces.getValue(EUPersonalID.EUPID_NAMESPACE)

        val defaults = mapOf(
            "family_name" to p.familyName,
            "given_name" to p.givenName,
            "birth_date" to dobStr,
            "place_of_birth" to (p.birthPlace.nonBlank() ?: "Sample City, ZZ"),
            "birth_place" to p.birthPlace.nonBlank(),
            "personal_administrative_number" to p.personIdentifier.nonBlank(),
            "resident_address" to addr.formatted.nonBlank(),
            "resident_country" to addr.country.nonBlank(),
            "resident_state" to addr.region.nonBlank(),
            "resident_city" to addr.locality.nonBlank(),
            "resident_postal_code" to addr.postalCode.nonBlank(),
            "resident_street" to addr.street.nonBlank(),
            "resident_house_number" to addr.houseNumber.nonBlank(),
            "sex" to p.sex?.toString(),
            "nationality" to p.nationality.firstOrNull()?.nonBlank(),
            "issuance_date" to today.toString(),
            "expiry_date" to today.plus(5, DateTimeUnit.YEAR).toString(),
            "issuing_authority" to "Utopia Central Registry",
            "issuing_country" to (addr.country.nonBlank() ?: "ZZ"),
            "document_number" to CredentialFieldRandomizer.generatePidDocumentNumber(random),
            "age_in_years" to computeAgeYears(dob, now).toString(),
            "age_birth_year" to dob.year.toString(),
            "age_over_18" to computeAgeOver(dob, 18, now).toString(),
            "age_over_21" to computeAgeOver(dob, 21, now).toString(),
        )
        val derivedIds = setOf("age_in_years", "age_birth_year", "age_over_18", "age_over_21")

        val fields = mutableListOf<ClaimFieldDto>()
        for ((elemId, de) in pidNs.dataElements) {
            if (elemId == "portrait") {
                fields.add(
                    buildIdentityPortraitField(
                        fieldId = "portrait",
                        label = de.attribute.displayName,
                        mandatory = de.mandatory,
                        identity = identity,
                        systemOfRecordStore = systemOfRecordStore,
                    )
                )
            } else {
                val (fieldType, options) = de.attribute.type.toFieldSpec()
                val v = defaults[elemId]
                val isDerived = elemId in derivedIds
                val included = de.mandatory || isDerived || !v.isNullOrBlank()
                fields.add(
                    ClaimFieldDto(
                        id = elemId,
                        label = de.attribute.displayName,
                        type = fieldType,
                        mandatory = de.mandatory,
                        included = included,
                        derived = isDerived,
                        value = v ?: if (fieldType == "boolean") "false" else "",
                        options = options,
                        randomizer = if (elemId == "document_number") CredentialFieldRandomizer.KIND_PID_DOCUMENT_NUMBER else null,
                    )
                )
            }
        }

        val effectiveSupportsKeyAuth = !effectiveProofPolicy.keyless
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = EUPersonalID.EUPID_NAMESPACE,
                    label = "Namespace: ${EUPersonalID.EUPID_NAMESPACE}",
                    fields = fields,
                )
            ),
            supportsKeyAuthorizations = effectiveSupportsKeyAuth,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = if (effectiveSupportsKeyAuth) {
                KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence)
            } else {
                null
            },
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[EUPersonalID.EUPID_NAMESPACE] ?: return
        ns["age_in_years"]?.let { ns["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        ns["age_birth_year"]?.let { ns["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        ns["age_over_18"]?.let { ns["age_over_18"] = it.copy(value = computeAgeOver(birthDate, 18, now).toString()) }
        ns["age_over_21"]?.let { ns["age_over_21"] = it.copy(value = computeAgeOver(birthDate, 21, now).toString()) }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "pid_mdoc requires a key-binding public key" }
        }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            effectiveKey,
            now,
            signingProfile,
            revocationStatus,
            if (effectiveKey != null) resolvedDraft.keyAuthorizations else ResolvedKeyAuthorizations(),
        )
    }
}

/** 3. EU Personal ID SD-JWT VC (`pid_sd_jwt`). */
class SdJwtPidCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "pid_sd_jwt"
    override val scope = "core"
    override val format = CredentialFormat.SdJwt(EUPersonalID.EUPID_VCT)
    override val docTypeOrVct = EUPersonalID.EUPID_VCT
    override val name = "Personal ID"
    override val logoAsset = "card-pid-sd-jwt.jpg"

    override val documentType = EUPersonalID.getDocumentType()
    private val docType get() = documentType

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val p = person.profile
        val addr = p.address
        val dobStr = p.birthDate
        val dob = LocalDate.parse(dobStr)
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val countryOptions = docType.jsonDocumentType?.claims?.get("address.country")?.type?.toFieldSpec()?.second
        val sexOptions = docType.jsonDocumentType?.claims?.get("sex")?.type?.toFieldSpec()?.second

        val topFields = listOf(
            ClaimFieldDto("family_name", "Family name", "string", true, true, value = p.familyName),
            ClaimFieldDto("given_name", "Given name", "string", true, true, value = p.givenName),
            ClaimFieldDto("birthdate", "Date of birth", "date", true, true, value = dobStr),
            buildIdentityPortraitField("picture", "Portrait (picture)", false, identity, systemOfRecordStore),
            ClaimFieldDto("birth_place", "Place of birth", "string", false, p.birthPlace.isNotBlank(), value = p.birthPlace),
            ClaimFieldDto(
                id = "nationalities",
                label = "Nationalities",
                type = "string_list",
                mandatory = false,
                included = p.nationality.isNotEmpty(),
                listValue = p.nationality,
            ),
            ClaimFieldDto("sex", "Sex", "int_enum", false, p.sex != null, value = p.sex?.toString().orEmpty(), options = sexOptions),
            ClaimFieldDto("personal_administrative_number", "Personal ID number", "string", false, p.personIdentifier.isNotBlank(), value = p.personIdentifier),
            ClaimFieldDto("date_of_issuance", "Date of issuance", "date", false, true, value = today.toString()),
            ClaimFieldDto("date_of_expiry", "Date of expiry", "date", false, true, value = today.plus(5, DateTimeUnit.YEAR).toString()),
            ClaimFieldDto("issuing_authority", "Issuing authority", "string", false, true, value = "Utopia Central Registry"),
            ClaimFieldDto("issuing_country", "Issuing country", "enum", false, true, value = addr.country.nonBlank() ?: "ZZ", options = countryOptions),
            ClaimFieldDto("age_in_years", "Age in years", "number", false, true, derived = true, value = computeAgeYears(dob, now).toString()),
            ClaimFieldDto("age_birth_year", "Birth year", "number", false, true, derived = true, value = dob.year.toString()),
            ClaimFieldDto("age_equal_or_over.18", "Age 18 or over", "boolean", false, true, derived = true, value = computeAgeOver(dob, 18, now).toString()),
            ClaimFieldDto("age_equal_or_over.21", "Age 21 or over", "boolean", false, true, derived = true, value = computeAgeOver(dob, 21, now).toString()),
        )

        val addrFields = listOf(
            ClaimFieldDto("formatted", "Formatted address", "string", false, addr.formatted.isNotBlank(), value = addr.formatted),
            ClaimFieldDto("street_address", "Street address", "string", false, addr.street.isNotBlank(), value = addr.street),
            ClaimFieldDto("house_number", "House number", "string", false, addr.houseNumber.isNotBlank(), value = addr.houseNumber),
            ClaimFieldDto("locality", "City / Locality", "string", false, addr.locality.isNotBlank(), value = addr.locality),
            ClaimFieldDto("region", "State / Region", "string", false, addr.region.isNotBlank(), value = addr.region),
            ClaimFieldDto("postal_code", "Postal code", "string", false, addr.postalCode.isNotBlank(), value = addr.postalCode),
            ClaimFieldDto("country", "Country", "enum", false, addr.country.isNotBlank(), value = addr.country, options = countryOptions),
        )

        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto("claims", "SD-JWT Claims", topFields),
                ClaimNamespaceGroupDto("address", "Address (address)", addrFields),
            ),
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val claims = groups["claims"] ?: return
        claims["age_in_years"]?.let { claims["age_in_years"] = it.copy(value = computeAgeYears(birthDate, now).toString()) }
        claims["age_birth_year"]?.let { claims["age_birth_year"] = it.copy(value = birthDate.year.toString()) }
        claims["age_equal_or_over.18"]?.let { claims["age_equal_or_over.18"] = it.copy(value = computeAgeOver(birthDate, 18, now).toString()) }
        claims["age_equal_or_over.21"]?.let { claims["age_equal_or_over.21"] = it.copy(value = computeAgeOver(birthDate, 21, now).toString()) }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "pid_sd_jwt requires a key-binding public key" }
        }
        val claimsGroup = resolvedDraft.base.groups.first { it.id == "claims" }.fields.filter { it.included }
        val addrGroup = resolvedDraft.base.groups.first { it.id == "address" }.fields.filter { it.included }
        val ageEqualOrOver = mutableMapOf<String, Boolean>()

        val claims = buildJsonObject {
            for (field in claimsGroup) {
                if (field.id.startsWith("age_equal_or_over.")) {
                    ageEqualOrOver[field.id.removePrefix("age_equal_or_over.")] = field.value == "true"
                    continue
                }
                when (field.type) {
                    "string", "date", "enum" -> put(field.id, field.value.orEmpty())
                    "number", "int_enum" -> field.value?.toLongOrNull()?.let { put(field.id, it) }
                    "boolean" -> put(field.id, field.value == "true")
                    "string_list" -> put(
                        field.id,
                        buildJsonArray { (field.listValue ?: emptyList()).forEach { add(it) } },
                    )
                    "image" -> {
                        val img = resolvedDraft.resolvedImages["claims" to field.id]!!
                        put(field.id, imageToDataUri(img.bytes, img.mediaType))
                    }
                }
            }
            if (ageEqualOrOver.isNotEmpty()) {
                put(
                    "age_equal_or_over",
                    buildJsonObject {
                        ageEqualOrOver.forEach { (k, v) -> put(k, v) }
                    },
                )
            }
            if (addrGroup.isNotEmpty()) {
                put(
                    "address",
                    buildJsonObject {
                        addrGroup.forEach { put(it.id, it.value.orEmpty()) }
                    },
                )
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, effectiveKey, now, signingProfile, revocationStatus)
    }
}

/** 4. Age Verification ISO mdoc (`mDoc-AgeVerification`). */
class AgeVerificationCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "mDoc-AgeVerification"
    override val scope = "core"
    override val format = CredentialFormat.Mdoc(AgeVerification.AV_DOCTYPE)
    override val docTypeOrVct = AgeVerification.AV_DOCTYPE
    override val name = "Age verification"
    override val logoAsset = "card-age-verification.jpg"

    override val documentType = AgeVerification.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null
    private val ageThresholds = listOf(13, 15, 16, 18, 21, 23, 25, 27, 28, 40, 60, 65, 67)

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val dobStr = person.profile.birthDate
        val dob = LocalDate.parse(dobStr)
        val fields = ageThresholds.map { age ->
            val key = "age_over_${age.toString().padStart(2, '0')}"
            ClaimFieldDto(
                id = key,
                label = "Age over $age",
                type = "boolean",
                mandatory = true,
                included = true,
                derived = true,
                value = computeAgeOverIsoInstant(dob, age, now).toString(),
            )
        }
        val effectiveSupportsKeyAuth = !effectiveProofPolicy.keyless
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            hasDerivedAgeFields = true,
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = dobStr,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = AgeVerification.AV_NAMESPACE,
                    label = "Namespace: ${AgeVerification.AV_NAMESPACE}",
                    fields = fields,
                )
            ),
            supportsKeyAuthorizations = effectiveSupportsKeyAuth,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = if (effectiveSupportsKeyAuth) {
                KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence)
            } else {
                null
            },
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override fun recomputeDerivedAge(
        groups: Map<String, MutableMap<String, ClaimFieldDto>>,
        birthDate: LocalDate,
        now: Instant,
    ) {
        val ns = groups[AgeVerification.AV_NAMESPACE] ?: return
        for (age in ageThresholds) {
            val key = "age_over_${age.toString().padStart(2, '0')}"
            ns[key]?.let {
                ns[key] = it.copy(value = computeAgeOverIsoInstant(birthDate, age, now).toString())
            }
        }
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "mDoc-AgeVerification requires a key-binding public key" }
        }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            effectiveKey,
            now,
            signingProfile,
            revocationStatus,
            if (effectiveKey != null) resolvedDraft.keyAuthorizations else ResolvedKeyAuthorizations(),
        )
    }
}

private val MOVIE_RATING_OPTIONS = listOf(
    EnumOptionDto("NR", "NR - Not Rated"),
    EnumOptionDto("G", "G – General Audiences"),
    EnumOptionDto("PG", "PG – Parental Guidance Suggested"),
    EnumOptionDto("PG-13", "PG-13 – Parents Strongly Cautioned"),
    EnumOptionDto("R", "R – Restricted"),
    EnumOptionDto("NC-17", "NC-17 – Adults Only"),
)

private fun buildMovieTicketFields(now: Instant, random: Random): List<ClaimFieldDto> {
    val today = now.toLocalDateTime(TimeZone.UTC).date
    return listOf(
        ClaimFieldDto(
            id = "ticket_id",
            label = "Ticket number",
            type = "string",
            mandatory = true,
            included = true,
            value = CredentialFieldRandomizer.generateMovieTicketId(random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_TICKET_ID,
        ),
        ClaimFieldDto(
            id = "cinema",
            label = "Cinema theater",
            type = "string",
            mandatory = true,
            included = true,
            value = CredentialFieldRandomizer.generateMovieCinema(random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_CINEMA,
        ),
        ClaimFieldDto(
            id = "movie",
            label = "Movie title",
            type = "string",
            mandatory = true,
            included = true,
            value = CredentialFieldRandomizer.generateMovieTitle(random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_TITLE,
        ),
        ClaimFieldDto(
            id = "show_date_time",
            label = "Date and time of show",
            type = "datetime",
            mandatory = true,
            included = true,
            value = CredentialFieldRandomizer.generateMovieShowDateTime(today, random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_SHOW_DATE_TIME,
        ),
        ClaimFieldDto(
            id = "movie_rating",
            label = "Age rating code",
            type = "enum",
            mandatory = false,
            included = true,
            value = CredentialFieldRandomizer.generateMovieRating(random),
            options = MOVIE_RATING_OPTIONS,
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_RATING,
        ),
        ClaimFieldDto(
            id = "theater_id",
            label = "Theater",
            type = "string",
            mandatory = true,
            included = true,
            value = CredentialFieldRandomizer.generateMovieTheaterId(random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_THEATER_ID,
        ),
        ClaimFieldDto(
            id = "seat_id",
            label = "Seat",
            type = "string",
            mandatory = true,
            included = true,
            value = CredentialFieldRandomizer.generateMovieSeatId(random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_SEAT_ID,
        ),
        ClaimFieldDto(
            id = "parking_option",
            label = "Prepaid parking",
            type = "boolean",
            mandatory = false,
            included = true,
            value = CredentialFieldRandomizer.generateMovieParkingOption(random),
            randomizer = CredentialFieldRandomizer.KIND_MOVIE_PARKING_OPTION,
        ),
    )
}

/** 6. Utopia Movie Ticket — Keyless ISO mdoc (`utopia_movie_ticket_mdoc`). */
class UtopiaMovieTicketMdocCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "utopia_movie_ticket_mdoc"
    override val scope = "movie"
    override val format = CredentialFormat.Mdoc(UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE)
    override val docTypeOrVct = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE
    override val name = "Movie ticket"
    override val logoAsset = "card-movie-mdoc.jpg"
    override val defaultKeyless = true
    override val requiresIdentity = false

    override val documentType = UtopiaMovieTicket.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val effectiveSupportsKeyAuth = !effectiveProofPolicy.keyless
        val fields = buildMovieTicketFields(now, random) + listOf(
            ClaimFieldDto("poster", "Movie poster", "image", false, false)
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity?.id.orEmpty(),
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE,
                    label = "Namespace: ${UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE}",
                    fields = fields,
                )
            ),
            supportsKeyAuthorizations = effectiveSupportsKeyAuth,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = if (effectiveSupportsKeyAuth) {
                KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence)
            } else {
                null
            },
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "utopia_movie_ticket_mdoc requires a key-binding public key when key-bound" }
        }
        return signMdocIssuerSigned(
            docType = docTypeOrVct,
            issuerNamespaces = buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey = signingKey,
            authenticationKey = effectiveKey,
            now = now,
            cryptoOptions = signingProfile,
            revocationStatus = revocationStatus,
            keyAuthorizations = if (effectiveKey != null) resolvedDraft.keyAuthorizations else ResolvedKeyAuthorizations(),
        )
    }
}

/** 7. Utopia Movie Ticket — Keyless SD-JWT VC (`utopia_movie_ticket_sd_jwt`). */
class UtopiaMovieTicketSdJwtCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "utopia_movie_ticket_sd_jwt"
    override val scope = "movie"
    override val format = CredentialFormat.SdJwt(UtopiaMovieTicket.MOVIE_TICKET_VCT)
    override val docTypeOrVct = UtopiaMovieTicket.MOVIE_TICKET_VCT
    override val name = "Movie ticket"
    override val logoAsset = "card-movie-sd-jwt.jpg"
    override val defaultKeyless = true
    override val requiresIdentity = false
    override val documentType = UtopiaMovieTicket.getDocumentType()

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val fields = buildMovieTicketFields(now, random)
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity?.id.orEmpty(),
            groups = listOf(ClaimNamespaceGroupDto("claims", "SD-JWT Claims", fields)),
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "utopia_movie_ticket_sd_jwt requires a key-binding public key when key-bound" }
        }
        val claims = buildJsonObject {
            for (field in resolvedDraft.base.groups.first().fields.filter { it.included }) {
                when (field.type) {
                    "boolean" -> put(field.id, field.value == "true")
                    else -> put(field.id, field.value.orEmpty())
                }
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, authenticationKey = effectiveKey, now = now, cryptoOptions = signingProfile, revocationStatus = revocationStatus)
    }
}

/** 8. Loyalty Card ISO mdoc (`loyalty`). */
class LoyaltyCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "loyalty"
    override val scope = "loyalty"
    override val format = CredentialFormat.Mdoc(Loyalty.LOYALTY_DOCTYPE)
    override val docTypeOrVct = Loyalty.LOYALTY_DOCTYPE
    override val name = "Loyalty card"
    override val logoAsset = "card-loyalty.jpg"

    override val documentType = Loyalty.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val p = person.profile
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val fields = listOf(
            ClaimFieldDto(
                id = "merchant_name",
                label = "Merchant name",
                type = "string",
                mandatory = true,
                included = true,
                value = CredentialFieldRandomizer.generateLoyaltyMerchantName(random),
                randomizer = CredentialFieldRandomizer.KIND_LOYALTY_MERCHANT_NAME,
            ),
            ClaimFieldDto("family_name", "Family name", "string", true, true, value = p.familyName),
            ClaimFieldDto("given_name", "Given name", "string", true, true, value = p.givenName),
            buildIdentityPortraitField("portrait", "Photo of holder", true, identity, systemOfRecordStore),
            ClaimFieldDto(
                id = "membership_number",
                label = "Membership ID",
                type = "string",
                mandatory = false,
                included = true,
                value = CredentialFieldRandomizer.generateLoyaltyMembershipNumber(random),
                randomizer = CredentialFieldRandomizer.KIND_LOYALTY_MEMBERSHIP_NUMBER,
            ),
            ClaimFieldDto(
                id = "tier",
                label = "Tier",
                type = "string",
                mandatory = false,
                included = true,
                value = CredentialFieldRandomizer.generateLoyaltyTier(random),
                randomizer = CredentialFieldRandomizer.KIND_LOYALTY_TIER,
            ),
            ClaimFieldDto("issue_date", "Date of issue", "date", true, true, value = today.toString()),
            ClaimFieldDto("expiry_date", "Date of expiry", "date", true, true, value = today.plus(3, DateTimeUnit.YEAR).toString()),
        )
        val effectiveSupportsKeyAuth = !effectiveProofPolicy.keyless
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = Loyalty.LOYALTY_NAMESPACE,
                    label = "Namespace: ${Loyalty.LOYALTY_NAMESPACE}",
                    fields = fields,
                )
            ),
            supportsKeyAuthorizations = effectiveSupportsKeyAuth,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = if (effectiveSupportsKeyAuth) {
                KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence)
            } else {
                null
            },
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "loyalty requires a key-binding public key" }
        }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            effectiveKey,
            now,
            signingProfile,
            revocationStatus,
            if (effectiveKey != null) resolvedDraft.keyAuthorizations else ResolvedKeyAuthorizations(),
        )
    }
}

/** 9. Digital Payment Credential ISO mdoc (`payment_sca_mdoc`). */
class PaymentScaMdocCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "payment_sca_mdoc"
    override val scope = "payment"
    override val format = CredentialFormat.Mdoc(DigitalPaymentCredential.CARD_DOCTYPE)
    override val docTypeOrVct = DigitalPaymentCredential.CARD_DOCTYPE
    override val name = "Payment card"
    override val logoAsset = "card-payment-mdoc.jpg"

    override val documentType = DigitalPaymentCredential.getDocumentType()
    private val docType get() = documentType
    override val supportsPortraitEquivalence: Boolean =
        docType.mdocDocumentType?.supportsPortraitImageEquivalence != null

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val person = requireNotNull(identity) { "$configurationId requires an identity" }
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val lastFour = CredentialFieldRandomizer.generateLastFour(random)
        val masked = CredentialFieldRandomizer.maskLastFour(lastFour)
        val instrumentId = CredentialFieldRandomizer.generatePaymentInstrumentId(
            givenName = person.profile.givenName,
            lastFour = lastFour,
            random = random,
        )
        val fields = listOf(
            ClaimFieldDto(
                id = "issuer_name",
                label = "Issuer name",
                type = "string",
                mandatory = true,
                included = true,
                value = CredentialFieldRandomizer.generatePaymentIssuerName(random),
                randomizer = CredentialFieldRandomizer.KIND_PAYMENT_ISSUER_NAME,
            ),
            ClaimFieldDto(
                id = "payment_instrument_id",
                label = "Payment instrument ID",
                type = "string",
                mandatory = false,
                included = true,
                value = instrumentId,
                randomizer = CredentialFieldRandomizer.KIND_PAYMENT_INSTRUMENT_ID,
            ),
            ClaimFieldDto(
                id = "masked_account_reference",
                label = "Masked account reference",
                type = "string",
                mandatory = true,
                included = true,
                value = masked,
                randomizer = CredentialFieldRandomizer.KIND_PAYMENT_MASKED_ACCOUNT_REFERENCE,
            ),
            ClaimFieldDto("holder_name", "Holder name", "string", true, true, value = identity.displayName),
            ClaimFieldDto("issue_date", "Issue date", "date", true, true, value = today.toString()),
            ClaimFieldDto("expiry_date", "Expiry date", "date", true, true, value = today.plus(4, DateTimeUnit.YEAR).toString()),
        )
        val effectiveSupportsKeyAuth = !effectiveProofPolicy.keyless
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity.id,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = DigitalPaymentCredential.CARD_NAMESPACE,
                    label = "Namespace: ${DigitalPaymentCredential.CARD_NAMESPACE}",
                    fields = fields,
                )
            ),
            supportsKeyAuthorizations = effectiveSupportsKeyAuth,
            supportsPortraitEquivalence = supportsPortraitEquivalence,
            keyAuthorizations = if (effectiveSupportsKeyAuth) {
                KnownMdocTransactions.defaultKeyAuthorizations(supportsPortraitEquivalence)
            } else {
                null
            },
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "payment_sca_mdoc requires a key-binding public key" }
        }
        return signMdocIssuerSigned(
            docTypeOrVct,
            buildMdocNamespacesFromDraft(resolvedDraft),
            signingKey,
            effectiveKey,
            now,
            signingProfile,
            revocationStatus,
            if (effectiveKey != null) resolvedDraft.keyAuthorizations else ResolvedKeyAuthorizations(),
        )
    }
}

/** 10. EMVCo Digital Payment Credential SD-JWT VC (`payment_sca_sd_jwt`). */
class PaymentScaSdJwtCredentialFactory : ToolsCredentialFactory {
    override val configurationId = "payment_sca_sd_jwt"
    override val scope = "payment"
    override val format = CredentialFormat.SdJwt(DigitalPaymentCredentialSdJwt.CARD_VCT)
    override val docTypeOrVct = DigitalPaymentCredentialSdJwt.CARD_VCT
    override val name = "Payment card"
    override val logoAsset = "card-payment-sd-jwt.jpg"
    override val requiresIdentity = false
    override val documentType = DigitalPaymentCredentialSdJwt.getDocumentType()

    override suspend fun buildDraft(
        identity: IdentityRecord?,
        systemOfRecordStore: SystemOfRecordStore,
        now: Instant,
        random: Random,
        proofPolicyOverride: ResolvedProofPolicy?,
    ): CredentialClaimsDraft {
        val effectiveProofPolicy = proofPolicyOverride ?: defaultProofPolicy
        val fields = listOf(
            ClaimFieldDto(
                id = "credential_id",
                label = "Credential ID",
                type = "string",
                mandatory = true,
                included = true,
                value = CredentialFieldRandomizer.generatePaymentCredentialId(random),
                randomizer = CredentialFieldRandomizer.KIND_PAYMENT_CREDENTIAL_ID,
            ),
            ClaimFieldDto(
                id = "network",
                label = "Card network",
                type = "string",
                mandatory = true,
                included = true,
                value = CredentialFieldRandomizer.generatePaymentNetwork(random),
                randomizer = CredentialFieldRandomizer.KIND_PAYMENT_NETWORK,
            ),
            ClaimFieldDto(
                id = "last_four",
                label = "Last four digits",
                type = "string",
                mandatory = true,
                included = true,
                value = CredentialFieldRandomizer.generateLastFour(random),
                randomizer = CredentialFieldRandomizer.KIND_PAYMENT_LAST_FOUR,
            ),
        )
        return CredentialClaimsDraft(
            configurationId = configurationId,
            format = format.formatId,
            docTypeOrVct = docTypeOrVct,
            identityId = identity?.id.orEmpty(),
            groups = listOf(ClaimNamespaceGroupDto("claims", "SD-JWT Claims", fields)),
            supportsKeyless = supportsKeyless,
            proofPolicy = effectiveProofPolicy.toDto(),
            revocationOptions = CredentialRevocationOptionsDto.defaultForFormat(format.formatId),
        )
    }

    override suspend fun mint(
        resolvedDraft: ResolvedCredentialDraft,
        signingKey: AsymmetricKey.X509CertifiedExplicit,
        issuerBaseUrl: String,
        authenticationKey: PublicKey?,
        now: Instant,
        signingProfile: ResolvedSigningProfile,
        revocationStatus: RevocationStatus?,
    ): MintedCredentialResult {
        val effectiveKey = if (resolvedDraft.proofPolicy.keyless) {
            null
        } else {
            requireNotNull(authenticationKey) { "payment_sca_sd_jwt requires a key-binding public key" }
        }
        val claims = buildJsonObject {
            for (field in resolvedDraft.base.groups.first().fields.filter { it.included }) {
                put(field.id, field.value.orEmpty())
            }
        }
        return signSdJwt(docTypeOrVct, claims, signingKey, issuerBaseUrl, effectiveKey, now, signingProfile, revocationStatus)
    }
}
