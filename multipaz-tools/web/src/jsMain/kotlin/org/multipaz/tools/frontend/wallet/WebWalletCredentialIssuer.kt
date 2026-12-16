@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.wallet

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.minus
import kotlinx.datetime.plus
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemDateTimeString
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentAttributeSensitivity
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.JsonDocumentType
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.documenttype.knowntypes.SampleData
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.truncateToWholeSeconds
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Helper for issuing client-side self-signed ISO mdoc and IETF SD-JWT VC credentials
 * inside the opt-in Web Wallet.
 */
object WebWalletCredentialIssuer {
    const val DOMAIN_MDOC = "webwallet.mdoc"
    const val DOMAIN_MDOC_KEYLESS = "webwallet.mdoc.keyless"
    const val DOMAIN_SDJWT = "webwallet.sdjwt"
    const val DOMAIN_SDJWT_KEYLESS = "webwallet.sdjwt.keyless"

    const val DEFAULT_ISSUING_AUTHORITY = "Multipaz Tools Web Wallet Test Issuer"
    const val DEFAULT_ISSUING_COUNTRY = "ZZ"
    const val DEFAULT_SD_JWT_ISSUER = "https://tools.multipaz.org"
    const val DEFAULT_HOLDER_AGE_YEARS = 20

    private val AGE_OVER_REGEX = Regex("^age_(?:over_|above)(\\d+)$")

    /**
     * Returns the default sample JPEG portrait bytes bundled in `multipaz-doctypes`.
     */
    fun defaultPortraitBytes(): ByteArray = SampleData.PORTRAIT_BASE64URL.fromBase64Url()

    /**
     * Returns the top-level JSON claim name used for a holder portrait image, if any.
     */
    fun findJsonPortraitClaimName(jsonDocumentType: JsonDocumentType?): String? {
        if (jsonDocumentType == null) return null
        return jsonDocumentType.claims.entries.firstOrNull { (claimName, attr) ->
            !claimName.contains('.') &&
                attr.type == DocumentAttributeType.Picture &&
                (attr.sensitivity == DocumentAttributeSensitivity.PORTRAIT_IMAGE ||
                    attr.identifier == "picture" ||
                    attr.identifier == "portrait")
        }?.key
    }

    /**
     * Finds a fallback JSON sample value from the corresponding ISO mdoc attribute when
     * [DocumentAttribute.sampleValueJson] is not set.
     */
    fun findFallbackSampleJson(
        documentType: DocumentType,
        identifier: String,
    ): JsonElement? {
        val mdocDocType = documentType.mdocDocumentType ?: return null
        for (ns in mdocDocType.namespaces.values) {
            val sampleMdoc = ns.dataElements[identifier]?.attribute?.sampleValueMdoc
            if (sampleMdoc != null && sampleMdoc != Simple.NULL) {
                return sampleMdoc.toJson()
            }
        }
        return null
    }

    /**
     * Returns `true` if [documentType] represents a person/license document that defaults age to 20.
     */
    fun shouldDefaultToAge20(documentType: DocumentType): Boolean {
        val docType = documentType.mdocDocumentType?.docType
        val vct = documentType.jsonDocumentType?.vct
        return docType == DrivingLicense.MDL_DOCTYPE ||
            docType == PhotoID.PHOTO_ID_DOCTYPE ||
            docType == EUPersonalID.EUPID_DOCTYPE ||
            vct == EUPersonalID.EUPID_VCT
    }

    /**
     * Builds the default map of ISO mdoc data elements for [documentType].
     */
    fun buildDefaultMdocDataElements(
        documentType: DocumentType,
        today: LocalDate = Clock.System.now().toLocalDateTime(TimeZone.currentSystemDefault()).date,
    ): Map<Pair<String, String>, DataItem> {
        val mdocDocType = documentType.mdocDocumentType ?: return emptyMap()
        val peData = mdocDocType.supportsPortraitImageEquivalence
        val defaultExpiry = today.plus(5, DateTimeUnit.YEAR)
        val defaultDob = today.minus(DEFAULT_HOLDER_AGE_YEARS, DateTimeUnit.YEAR)
        val defaultToAge20 = shouldDefaultToAge20(documentType)
        val result = mutableMapOf<Pair<String, String>, DataItem>()

        for ((nsName, ns) in mdocDocType.namespaces) {
            for ((deName, de) in ns.dataElements) {
                if (peData != null && peData.namespace == nsName && peData.dataElementName == deName) {
                    continue
                }
                val sample = de.attribute.sampleValueMdoc
                val includeByDefault = de.mandatory || (sample != null && sample != Simple.NULL)
                if (!includeByDefault) continue

                val ageOverThreshold = if (defaultToAge20 && de.attribute.type == DocumentAttributeType.Boolean) {
                    AGE_OVER_REGEX.matchEntire(deName)?.groupValues?.get(1)?.toIntOrNull()
                } else {
                    null
                }

                val value: DataItem = when {
                    deName == "issuing_authority" && de.attribute.type == DocumentAttributeType.String ->
                        DEFAULT_ISSUING_AUTHORITY.toDataItem()
                    deName == "issuing_country" &&
                        (de.attribute.type == DocumentAttributeType.String ||
                            de.attribute.type is DocumentAttributeType.StringOptions) ->
                        DEFAULT_ISSUING_COUNTRY.toDataItem()
                    (deName == "issue_date" || deName == "issuance_date" || deName == "portrait_capture_date") &&
                        de.attribute.type == DocumentAttributeType.Date ->
                        today.toDataItemFullDate()
                    deName == "expiry_date" && de.attribute.type == DocumentAttributeType.Date ->
                        defaultExpiry.toDataItemFullDate()
                    defaultToAge20 && deName == "birth_date" && de.attribute.type == DocumentAttributeType.Date -> {
                        if (sample is CborMap) {
                            buildCborMap { put("birth_date", defaultDob.toDataItemFullDate()) }
                        } else {
                            defaultDob.toDataItemFullDate()
                        }
                    }
                    defaultToAge20 && deName == "age_in_years" && de.attribute.type == DocumentAttributeType.Number ->
                        DEFAULT_HOLDER_AGE_YEARS.toLong().toDataItem()
                    defaultToAge20 && deName == "age_birth_year" && de.attribute.type == DocumentAttributeType.Number ->
                        defaultDob.year.toLong().toDataItem()
                    ageOverThreshold != null ->
                        (DEFAULT_HOLDER_AGE_YEARS >= ageOverThreshold).toDataItem()
                    sample != null && sample != Simple.NULL -> sample
                    else -> defaultDataItemForAttribute(de.attribute, today, defaultDob)
                }
                result[Pair(nsName, deName)] = value
            }
        }
        return result
    }

    private fun defaultDataItemForAttribute(
        attribute: DocumentAttribute,
        today: LocalDate,
        defaultDob: LocalDate,
    ): DataItem = when (val type = attribute.type) {
        is DocumentAttributeType.String -> "".toDataItem()
        is DocumentAttributeType.Number -> 0L.toDataItem()
        is DocumentAttributeType.Boolean -> false.toDataItem()
        is DocumentAttributeType.Date -> {
            if (attribute.sampleValueMdoc is CborMap) {
                buildCborMap { put("birth_date", defaultDob.toDataItemFullDate()) }
            } else {
                today.toDataItemFullDate()
            }
        }
        is DocumentAttributeType.DateTime ->
            Clock.System.now().truncateToWholeSeconds().toDataItemDateTimeString()
        is DocumentAttributeType.IntegerOptions ->
            (type.options.firstOrNull { it.value != null }?.value ?: 0).toLong().toDataItem()
        is DocumentAttributeType.StringOptions ->
            (type.options.firstOrNull { it.value != null }?.value ?: "").toDataItem()
        is DocumentAttributeType.Blob,
        is DocumentAttributeType.Picture -> ByteString().toDataItem()
        is DocumentAttributeType.ComplexType -> buildCborMap {}
    }

    /**
     * Builds the default [JsonObject] of SD-JWT VC claims for [documentType].
     */
    fun buildDefaultJsonClaims(
        documentType: DocumentType,
        today: LocalDate = Clock.System.now().toLocalDateTime(TimeZone.currentSystemDefault()).date,
    ): JsonObject {
        val jsonDocType = documentType.jsonDocumentType ?: return buildJsonObject {}
        val portraitClaimName = findJsonPortraitClaimName(jsonDocType)
        val defaultExpiry = today.plus(5, DateTimeUnit.YEAR)
        val defaultDob = today.minus(DEFAULT_HOLDER_AGE_YEARS, DateTimeUnit.YEAR)
        val defaultToAge20 = shouldDefaultToAge20(documentType)

        return buildJsonObject {
            for ((claimName, attribute) in jsonDocType.claims) {
                if (claimName.contains('.') || claimName == portraitClaimName) {
                    continue
                }
                if (attribute.embeddedAttributes.isNotEmpty()) {
                    val parentSampleObj = attribute.sampleValueJson as? JsonObject
                    val subObj = buildJsonObject {
                        for (subAttr in attribute.embeddedAttributes) {
                            val ageOverThreshold = if (
                                defaultToAge20 &&
                                claimName == "age_equal_or_over" &&
                                subAttr.type == DocumentAttributeType.Boolean
                            ) {
                                subAttr.identifier.toIntOrNull()
                            } else {
                                null
                            }
                            if (ageOverThreshold != null) {
                                put(
                                    subAttr.identifier,
                                    JsonPrimitive(DEFAULT_HOLDER_AGE_YEARS >= ageOverThreshold),
                                )
                            } else {
                                val subSample = parentSampleObj?.get(subAttr.identifier)
                                    ?: subAttr.sampleValueJson
                                    ?: findFallbackSampleJson(documentType, subAttr.identifier)
                                if (subSample != null && subSample !is JsonNull) {
                                    put(subAttr.identifier, subSample)
                                }
                            }
                        }
                    }
                    if (subObj.isNotEmpty()) {
                        put(claimName, subObj)
                    }
                } else {
                    val rawSample = attribute.sampleValueJson
                        ?: findFallbackSampleJson(documentType, claimName)
                    val ageOverThreshold = if (defaultToAge20 && attribute.type == DocumentAttributeType.Boolean) {
                        AGE_OVER_REGEX.matchEntire(claimName)?.groupValues?.get(1)?.toIntOrNull()
                    } else {
                        null
                    }
                    val value: JsonElement? = when {
                        claimName == "issuing_authority" && attribute.type == DocumentAttributeType.String ->
                            JsonPrimitive(DEFAULT_ISSUING_AUTHORITY)
                        claimName == "issuing_country" &&
                            (attribute.type == DocumentAttributeType.String ||
                                attribute.type is DocumentAttributeType.StringOptions) ->
                            JsonPrimitive(DEFAULT_ISSUING_COUNTRY)
                        (claimName == "issue_date" || claimName == "date_of_issuance") &&
                            attribute.type == DocumentAttributeType.Date ->
                            JsonPrimitive(today.toString())
                        (claimName == "expiry_date" || claimName == "date_of_expiry") &&
                            attribute.type == DocumentAttributeType.Date ->
                            JsonPrimitive(defaultExpiry.toString())
                        defaultToAge20 &&
                            (claimName == "birth_date" || claimName == "birthdate") &&
                            attribute.type == DocumentAttributeType.Date ->
                            JsonPrimitive(defaultDob.toString())
                        defaultToAge20 &&
                            claimName == "age_in_years" &&
                            attribute.type == DocumentAttributeType.Number ->
                            JsonPrimitive(DEFAULT_HOLDER_AGE_YEARS)
                        defaultToAge20 &&
                            claimName == "age_birth_year" &&
                            attribute.type == DocumentAttributeType.Number ->
                            JsonPrimitive(defaultDob.year)
                        ageOverThreshold != null ->
                            JsonPrimitive(DEFAULT_HOLDER_AGE_YEARS >= ageOverThreshold)
                        rawSample != null && rawSample !is JsonNull -> rawSample
                        else -> null
                    }
                    if (value != null) {
                        put(claimName, value)
                    }
                }
            }
        }
    }

    /**
     * Derives a user-friendly display name for a newly issued document from its claims.
     */
    fun deriveDocumentDisplayName(
        documentType: DocumentType,
        mdocDataElements: Map<Pair<String, String>, DataItem>,
        jsonClaims: JsonObject,
    ): String {
        val givenName = mdocDataElements.entries
            .firstOrNull { it.key.second == "given_name" && it.value is Tstr }
            ?.value?.asTstr?.trim()
            ?: (jsonClaims["given_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
        val familyName = mdocDataElements.entries
            .firstOrNull { it.key.second == "family_name" && it.value is Tstr }
            ?.value?.asTstr?.trim()
            ?: (jsonClaims["family_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
        val residentName = mdocDataElements.entries
            .firstOrNull { it.key.second == "resident_name" && it.value is Tstr }
            ?.value?.asTstr?.trim()

        val fullName = listOfNotNull(
            givenName?.takeIf { it.isNotEmpty() },
            familyName?.takeIf { it.isNotEmpty() },
        ).joinToString(" ")

        return when {
            fullName.isNotEmpty() -> fullName
            !residentName.isNullOrEmpty() -> residentName
            else -> documentType.displayName
        }
    }

    /**
     * Generates a fresh Document Signer (DS) private key matching the curve/algorithm of [iacaCert]
     * when supported by Web Crypto / Multipaz, falling back to EC P-256 otherwise.
     */
    private suspend fun createDsPrivateKeyForIaca(iacaCert: X509Cert): PrivateKey {
        return when (val pub = iacaCert.publicKey) {
            is EcPublicKey -> {
                val curve = if (pub.curve in Crypto.supportedCurves) pub.curve else EcCurve.P256
                Crypto.createEcPrivateKey(curve)
            }
            is MlDsaPublicKey -> {
                if (pub.algorithm in Crypto.supportedMlDsaAlgorithms) {
                    Crypto.createMlDsaPrivateKey(pub.algorithm)
                } else {
                    Crypto.createEcPrivateKey(EcCurve.P256)
                }
            }
            is HybridPublicKey -> {
                if (pub.algorithm in Crypto.supportedHybridSigningAlgorithms) {
                    Crypto.createHybridPrivateKey(pub.algorithm)
                } else {
                    Crypto.createEcPrivateKey(EcCurve.P256)
                }
            }
            else -> Crypto.createEcPrivateKey(EcCurve.P256)
        }
    }

    /**
     * Mints a self-signed document in [documentStore] signed via a dynamically generated DS key
     * certified by [iacaKey].
     *
     * Supports ISO mdoc ([KeyBoundMdocCredential] / [KeylessMdocCredential]) and/or IETF SD-JWT VC
     * ([KeyBoundSdJwtVcCredential] / [KeylessSdJwtVcCredential]) credentials according to
     * [issueMdoc] and [issueSdJwt].
     *
     * @throws IllegalArgumentException if neither format can be issued or required inputs are invalid.
     */
    suspend fun issueDocument(
        documentStore: DocumentStore,
        secureArea: SecureArea,
        iacaKey: AsymmetricKey.X509Certified,
        documentType: DocumentType,
        issueMdoc: Boolean = documentType.mdocDocumentType != null,
        issueSdJwt: Boolean = documentType.jsonDocumentType != null,
        portraitBytes: ByteArray? = defaultPortraitBytes(),
        mdocDataElements: Map<Pair<String, String>, DataItem> = buildDefaultMdocDataElements(documentType),
        jsonClaims: JsonObject = buildDefaultJsonClaims(documentType),
        authorizedNamespaces: List<String> = emptyList(),
        authorizedDataElements: Map<String, List<String>> =
            if (documentType.mdocDocumentType?.keyBound == true &&
                documentType.mdocDocumentType?.supportsPortraitImageEquivalence != null
            ) {
                mapOf(ISO_23220_5_CHV_1_NAMESPACE to listOf(ISO_23220_5_CHV_1_DATA_ELEMENT))
            } else {
                emptyMap()
            },
        displayNameOverride: String? = null,
        sdJwtIssuer: String = DEFAULT_SD_JWT_ISSUER,
        deviceKeyAlgorithm: Algorithm = Algorithm.ESP256,
        now: Instant = Clock.System.now(),
    ): Document {
        val mdocDocType = if (issueMdoc) documentType.mdocDocumentType else null
        val jsonDocType = if (issueSdJwt) documentType.jsonDocumentType else null
        require(mdocDocType != null || jsonDocType != null) {
            "DocumentType '${documentType.displayName}' cannot be issued for the requested credential format(s)"
        }
        require(deviceKeyAlgorithm.isSigning && deviceKeyAlgorithm in secureArea.supportedAlgorithms) {
            "Unsupported device key signing algorithm: ${deviceKeyAlgorithm.name}"
        }

        val conflict = authorizedNamespaces.toSet().intersect(authorizedDataElements.keys)
        require(conflict.isEmpty()) {
            "Namespace(s) ${conflict.joinToString()} cannot appear in both authorized namespaces and " +
                "authorized data elements"
        }

        val peData = mdocDocType?.supportsPortraitImageEquivalence
        if (peData != null) {
            requireNotNull(portraitBytes) {
                "portraitBytes must be provided when supportsPortraitImageEquivalence is non-null"
            }
        }

        val finalMdocDataElements = mdocDataElements.toMutableMap()
        if (peData != null && portraitBytes != null) {
            finalMdocDataElements[Pair(peData.namespace, peData.dataElementName)] = ByteString(portraitBytes).toDataItem()
        }

        val jsonPortraitClaim = findJsonPortraitClaimName(jsonDocType)
        val finalJsonClaims = buildJsonObject {
            for ((k, v) in jsonClaims) {
                put(k, v)
            }
            if (jsonPortraitClaim != null && portraitBytes != null) {
                put(jsonPortraitClaim, JsonPrimitive(portraitBytes.toBase64Url()))
            }
        }

        val docDisplayName = displayNameOverride?.trim()?.takeIf { it.isNotEmpty() }
            ?: deriveDocumentDisplayName(
                documentType = documentType,
                mdocDataElements = finalMdocDataElements,
                jsonClaims = finalJsonClaims,
            )

        val iacaCert = iacaKey.certChain.certificates.first()
        val effectiveNow = now.truncateToWholeSeconds()
        val rawValidFrom = effectiveNow - 1.days
        val rawValidUntil = effectiveNow + 365.days
        val validFrom = maxOf(rawValidFrom, iacaCert.validityNotBefore)
        val validUntil = minOf(rawValidUntil, iacaCert.validityNotAfter)
        require(validFrom < validUntil) {
            "Active IACA certificate validity window cannot cover a newly issued Document Signer certificate"
        }

        val document = documentStore.createDocument(
            displayName = docDisplayName,
            typeDisplayName = documentType.displayName,
        )

        val keySettings = SoftwareCreateKeySettings.Builder()
            .setAlgorithm(deviceKeyAlgorithm)
            .build()

        var success = false
        try {
            val dsPrivateKey = createDsPrivateKeyForIaca(iacaCert)
            dsPrivateKey.use {
                val dsCert = MdocUtil.generateDsCertificate(
                    iacaKey = iacaKey,
                    dsKey = dsPrivateKey.publicKey,
                    subject = X500Name.fromName("C=US,ST=MA,O=Multipaz,CN=Multipaz Tools Web Wallet DS"),
                    serial = ASN1Integer.fromRandom(128),
                    validFrom = validFrom,
                    validUntil = validUntil,
                )
                val dsCertChain = X509CertChain(
                    listOf(dsCert) + iacaKey.certChain.certificates.drop(1)
                )
                val dsKey = AsymmetricKey.X509CertifiedExplicit(
                    certChain = dsCertChain,
                    privateKey = dsPrivateKey,
                )

                if (mdocDocType != null) {
                    val issuerNamespaces = buildIssuerNamespaces {
                        val byNamespace = finalMdocDataElements.entries.groupBy { it.key.first }
                        for ((nsName, entries) in byNamespace) {
                            addNamespace(nsName) {
                                for (entry in entries) {
                                    addDataElement(entry.key.second, entry.value)
                                }
                            }
                        }
                    }

                    val algId = dsKey.algorithm.coseAlgorithmIdentifier
                        ?: error("DS key algorithm ${dsKey.algorithm} has no COSE algorithm identifier")
                    val protectedHeaders = mapOf<CoseLabel, DataItem>(
                        Pair(
                            CoseNumberLabel(Cose.COSE_LABEL_ALG),
                            algId.toDataItem(),
                        )
                    )
                    val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                        Pair(
                            CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN),
                            dsKey.certChain.toDataItem(),
                        )
                    )

                    if (mdocDocType.keyBound) {
                        val mdocCredential = KeyBoundMdocCredential.create(
                            document = document,
                            asReplacementForIdentifier = null,
                            domain = DOMAIN_MDOC,
                            secureArea = secureArea,
                            docType = mdocDocType.docType,
                            createKeySettings = keySettings,
                        )
                        val mso = MobileSecurityObject(
                            version = "1.0",
                            docType = mdocDocType.docType,
                            signedAt = validFrom,
                            validFrom = validFrom,
                            validUntil = validUntil,
                            expectedUpdate = null,
                            digestAlgorithm = Algorithm.SHA256,
                            valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
                            deviceKey = mdocCredential.getAttestation().publicKey,
                            deviceKeyAuthorizedNamespaces = authorizedNamespaces,
                            deviceKeyAuthorizedDataElements = authorizedDataElements,
                        )
                        val taggedEncodedMso = Cbor.encode(
                            Tagged(
                                Tagged.ENCODED_CBOR,
                                Bstr(Cbor.encode(mso.toDataItem())),
                            )
                        )
                        val encodedIssuerAuth = Cbor.encode(
                            Cose.coseSign1Sign(
                                dsKey,
                                taggedEncodedMso.toByteArray(),
                                true,
                                protectedHeaders,
                                unprotectedHeaders,
                            ).toDataItem()
                        )
                        val issuerProvidedAuthenticationData = Cbor.encode(
                            buildCborMap {
                                put("nameSpaces", issuerNamespaces.toDataItem())
                                put("issuerAuth", RawCbor(encodedIssuerAuth))
                            }
                        )
                        mdocCredential.certify(issuerProvidedAuthenticationData)
                    } else {
                        val mdocCredential = KeylessMdocCredential.create(
                            document = document,
                            asReplacementForIdentifier = null,
                            domain = DOMAIN_MDOC_KEYLESS,
                            docType = mdocDocType.docType,
                        )
                        val mso = MobileSecurityObject(
                            version = "1.0",
                            docType = mdocDocType.docType,
                            signedAt = validFrom,
                            validFrom = validFrom,
                            validUntil = validUntil,
                            expectedUpdate = null,
                            digestAlgorithm = Algorithm.SHA256,
                            valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
                            deviceKey = null,
                            deviceKeyAuthorizedNamespaces = emptyList(),
                            deviceKeyAuthorizedDataElements = emptyMap(),
                        )
                        val taggedEncodedMso = Cbor.encode(
                            Tagged(
                                Tagged.ENCODED_CBOR,
                                Bstr(Cbor.encode(mso.toDataItem())),
                            )
                        )
                        val encodedIssuerAuth = Cbor.encode(
                            Cose.coseSign1Sign(
                                dsKey,
                                taggedEncodedMso.toByteArray(),
                                true,
                                protectedHeaders,
                                unprotectedHeaders,
                            ).toDataItem()
                        )
                        val issuerProvidedAuthenticationData = Cbor.encode(
                            buildCborMap {
                                put("nameSpaces", issuerNamespaces.toDataItem())
                                put("issuerAuth", RawCbor(encodedIssuerAuth))
                            }
                        )
                        mdocCredential.certify(issuerProvidedAuthenticationData)
                    }
                }

                if (jsonDocType != null) {
                    if (jsonDocType.keyBound) {
                        val sdJwtCredential = KeyBoundSdJwtVcCredential.create(
                            document = document,
                            asReplacementForIdentifier = null,
                            domain = DOMAIN_SDJWT,
                            secureArea = secureArea,
                            vct = jsonDocType.vct,
                            createKeySettings = keySettings,
                        )
                        val sdJwt = SdJwt.create(
                            issuerKey = dsKey,
                            kbKey = sdJwtCredential.getAttestation().publicKey,
                            claims = finalJsonClaims,
                            nonSdClaims = buildJsonObject {
                                put("iss", sdJwtIssuer)
                                put("vct", sdJwtCredential.vct)
                                put("iat", validFrom.epochSeconds)
                                put("nbf", validFrom.epochSeconds)
                                put("exp", validUntil.epochSeconds)
                            },
                        )
                        sdJwtCredential.certify(sdJwt.compactSerialization.encodeToByteString())
                    } else {
                        val sdJwtCredential = KeylessSdJwtVcCredential.create(
                            document = document,
                            asReplacementForIdentifier = null,
                            domain = DOMAIN_SDJWT_KEYLESS,
                            vct = jsonDocType.vct,
                        )
                        val sdJwt = SdJwt.create(
                            issuerKey = dsKey,
                            kbKey = null,
                            claims = finalJsonClaims,
                            nonSdClaims = buildJsonObject {
                                put("iss", sdJwtIssuer)
                                put("vct", sdJwtCredential.vct)
                                put("iat", validFrom.epochSeconds)
                                put("nbf", validFrom.epochSeconds)
                                put("exp", validUntil.epochSeconds)
                            },
                        )
                        sdJwtCredential.certify(sdJwt.compactSerialization.encodeToByteString())
                    }
                }
            }

            document.edit {
                provisioned = true
            }
            success = true
            return document
        } finally {
            if (!success) {
                withContext(NonCancellable) {
                    try {
                        documentStore.deleteDocument(document.identifier)
                    } catch (_: Exception) {
                    }
                }
            }
        }
    }

    /**
     * Populates an empty Web Wallet [documentStore] with starter test credentials (a Mobile Driving
     * License in ISO mdoc format and an EU Personal ID in both ISO mdoc and SD-JWT VC formats).
     */
    suspend fun issueStarterDocuments(
        documentStore: DocumentStore,
        secureArea: SecureArea,
        iacaKey: AsymmetricKey.X509Certified,
        now: Instant = Clock.System.now(),
    ): List<Document> {
        if (documentStore.listDocumentIds().isNotEmpty()) {
            return emptyList()
        }
        val portrait = defaultPortraitBytes()
        val issued = mutableListOf<Document>()
        val mdl = DrivingLicense.getDocumentType()
        issued += issueDocument(
            documentStore = documentStore,
            secureArea = secureArea,
            iacaKey = iacaKey,
            documentType = mdl,
            issueMdoc = true,
            issueSdJwt = false,
            portraitBytes = portrait,
            now = now,
        )
        val euPid = EUPersonalID.getDocumentType()
        issued += issueDocument(
            documentStore = documentStore,
            secureArea = secureArea,
            iacaKey = iacaKey,
            documentType = euPid,
            issueMdoc = true,
            issueSdJwt = true,
            portraitBytes = portrait,
            now = now,
        )
        return issued
    }
}
