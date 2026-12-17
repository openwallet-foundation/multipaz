package org.multipaz.openid.vp

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.TransactionData
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.verification.MdocQueryData
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.QueryData
import org.multipaz.verification.DelegationPolicy
import org.multipaz.verification.SdJwtQueryData
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifiedPresentation
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Strongly-typed representation of an OpenID4VP 1.0 `vp_token` object (Section 8.1).
 *
 * Maps each DCQL credential query identifier to a non-empty list of encoded credential
 * presentations (base64url-encoded CBOR `DeviceResponse` strings for `mso_mdoc`/`mso_mdoc_zk`,
 * or compact-serialized SD-JWT / SD-JWT+KB strings for `dc+sd-jwt`).
 *
 * To construct an instance use [buildVpToken] or [fromPresentations]. For wire payloads use
 * [fromJson] or [fromJsonString]. Call [verify] to verify presentations against an
 * [AuthorizationRequest].
 *
 * @property presentations map from DCQL credential query ID to its non-empty list of encoded
 *   presentations.
 */
@ConsistentCopyVisibility
data class VpToken private constructor(
    val presentations: Map<String, List<String>>,
) {
    init {
        for ((credId, entries) in presentations) {
            require(credId.isNotEmpty()) {
                "Credential query id in vp_token must not be empty"
            }
            require(entries.isNotEmpty()) {
                "Empty presentation list for credential query '$credId' in vp_token"
            }
            for (entry in entries) {
                require(entry.isNotEmpty()) {
                    "Invalid presentation entry for credential query '$credId' in vp_token: expected non-empty string"
                }
            }
        }
    }

    /** Set of DCQL credential query identifiers present in this [VpToken]. */
    val credentialQueryIds: Set<String>
        get() = presentations.keys

    /**
     * Returns the list of encoded presentations for [credentialQueryId], or `null` if absent.
     *
     * @param credentialQueryId the DCQL credential query identifier.
     * @return the list of encoded presentations for [credentialQueryId], or `null` if absent.
     */
    operator fun get(credentialQueryId: String): List<String>? = presentations[credentialQueryId]

    /**
     * Returns `true` if [presentations] contains no credential query entries.
     *
     * @return `true` if [presentations] is empty, `false` otherwise.
     */
    fun isEmpty(): Boolean = presentations.isEmpty()

    /**
     * Decodes all presentations under [credentialQueryId] as unverified ISO 18013-5
     * [DeviceResponse] objects from base64url-encoded CBOR.
     *
     * Note: Returned [DeviceResponse] instances have NOT yet been verified via
     * [DeviceResponse.verify]; accessing [DeviceResponse.documents] before verification throws
     * [IllegalStateException]. Prefer [VpToken.verify] for end-to-end verification.
     *
     * @param credentialQueryId the DCQL credential query identifier.
     * @return decoded [DeviceResponse] list, or empty if [credentialQueryId] is not present.
     * @throws IllegalArgumentException if any entry is invalid base64url or malformed `DeviceResponse` CBOR.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun getDeviceResponses(credentialQueryId: String): List<DeviceResponse> {
        val entries = presentations[credentialQueryId] ?: return emptyList()
        return entries.map { encoded ->
            DeviceResponse.fromDataItem(Cbor.decode(encoded.fromBase64Url()))
        }
    }

    /**
     * Serializes this [VpToken] to its OpenID4VP Section 8.1 JSON object representation.
     *
     * @return the OpenID4VP Section 8.1 `vp_token` [JsonObject].
     */
    fun toJson(): JsonObject = buildJsonObject {
        for ((credId, entries) in presentations) {
            putJsonArray(credId) {
                for (entry in entries) {
                    add(entry)
                }
            }
        }
    }

    /**
     * Serializes this [VpToken] to a JSON string.
     *
     * @return this [VpToken] serialized as a JSON string.
     */
    fun toJsonString(): String = Json.encodeToString(JsonObject.serializer(), toJson())

    /**
     * Verifies every presentation in this [VpToken] against [authorizationRequest].
     *
     * Callers MUST pass the verifier's own trusted [AuthorizationRequest] (not untrusted client
     * input). The following checks are performed:
     * - Rejects empty [VpToken], unknown DCQL query IDs, and `multiple = false` cardinality violations.
     * - Enforces `client_metadata.vp_formats_supported` format and signing algorithm restrictions.
     * - For ISO mdoc (`mso_mdoc` / `mso_mdoc_zk`): verifies `IssuerAuth`, `Mdl`/`DeviceAuth`
     *   signatures (or Zero-Knowledge Proofs via [zkSystemRepository]) bound to [sessionTranscript],
     *   key-binding requirements, and `docType`.
     * - For SD-JWT (`dc+sd-jwt`): verifies `typ`, `x5c` certificate chain validity at [atTime],
     *   issuer and KB-JWT signatures, [AuthorizationRequest.nonce], `transaction_data` hashes, and
     *   audience binding.
     *   - If [expectedAudience] is supplied, uses it directly.
     *   - For DC API requests (`dc_api` / `dc_api.jwt`) with `expected_origins`, permits any
     *     `"origin:<origin>"` entry from `expected_origins`. For unsigned `dc_api` requests without
     *     `expected_origins`, never falls back to `client_id` and fails closed for key-bound
     *     presentations unless [expectedAudience] is explicitly passed.
     *   - For `direct_post` / `direct_post.jwt`, expects [AuthorizationRequest.clientId].
     * - Verifies all DCQL `claims`, `claim_sets`, `trusted_authorities`, and `credential_sets`
     *   requirements are satisfied.
     *
     * Callers remain responsible for:
     * - Determining whether issuer document-signing certificate chains in
     *   [VerifiedPresentation.documentSignerCertChain] are trusted (e.g. via
     *   `TrustManagerInterface`).
     * - Checking X.509 CRL/OCSP certificate revocation and credential revocation status
     *   ([VerifiedPresentation.revocationStatus]).
     * - Checking profile-specific issuer policies (such as SD-JWT VC `iss`/SAN matching).
     *
     * @param authorizationRequest the [AuthorizationRequest] to verify this response against.
     * @param sessionTranscript the CBOR `SessionTranscript`, required if any query in
     *   [authorizationRequest] targets `mso_mdoc` or `mso_mdoc_zk`.
     * @param atTime timestamp at which to validate certificates, MSO validity, and JWT claims.
     * @param documentTypeRepository optional [DocumentTypeRepository] required when
     *   [authorizationRequest] includes `transaction_data`, or for schema-aware `vct` aliasing.
     * @param zkSystemRepository optional [ZkSystemRepository] for verifying `mso_mdoc_zk` proofs.
     * @param expectedAudience optional explicit expected KB-JWT `aud` override (required for
     *   key-bound SD-JWT presentations returned under unsigned `dc_api` without `expected_origins`).
     * @param delegation whether SD-JWT credentials may be returned as Delegated SD-JWTs, and what
     *   kinds of one are accepted; `null` (the default) refuses delegation. A non-`null` policy
     *   applies to **every** SD-JWT credential query in the response, not only queries whose
     *   transaction data holds a delegating type — check [JsonVerifiedPresentation.delegation] on
     *   each returned presentation if delegation is expected only for some of them.
     * @return verified [VerifiedPresentation] list covering every presented credential.
     * @throws IllegalArgumentException if transaction data parsing fails or `documentTypeRepository`
     *   is missing when required by `transaction_data`.
     * @throws IllegalStateException if any cryptographic, structural, format, audience,
     *   transaction, or DCQL satisfaction check fails.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class,
    )
    suspend fun verify(
        authorizationRequest: AuthorizationRequest,
        sessionTranscript: DataItem? = null,
        atTime: Instant = Clock.System.now(),
        documentTypeRepository: DocumentTypeRepository? = null,
        zkSystemRepository: ZkSystemRepository? = null,
        expectedAudience: String? = null,
        delegation: DelegationPolicy? = null,
    ): List<VerifiedPresentation> {
        val transactionDataMap = if (authorizationRequest.transactionData.isNotEmpty()) {
            val repo = documentTypeRepository
                ?: throw IllegalArgumentException(
                    "documentTypeRepository is required when request contains transaction_data"
                )
            authorizationRequest.parseTransactionData(repo)
        } else {
            emptyMap()
        }
        val (derivedAudience, derivedAudiences) = when {
            expectedAudience != null -> expectedAudience to null
            authorizationRequest.responseMode.isDcApi -> {
                val origins = authorizationRequest.expectedOrigins
                if (!origins.isNullOrEmpty()) {
                    null to origins.map { "origin:$it" }.toSet()
                } else {
                    // Unsigned dc_api requests have no expected_origins; never fall back to client_id.
                    null to null
                }
            }
            else -> authorizationRequest.clientId to null
        }
        val queryData = QueryData.fromDcql(authorizationRequest.dcqlQuery.toJson()).associateBy { it.id!! }
        return verifyInternal(
            now = atTime,
            sessionTranscript = sessionTranscript,
            nonce = authorizationRequest.nonce,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            transactionDataMap = transactionDataMap,
            queryData = queryData,
            expectedAudience = derivedAudience,
            dcqlQuery = authorizationRequest.dcqlQuery,
            vpFormatsSupported = authorizationRequest.clientMetadata?.vpFormatsSupported,
            expectedAudiences = derivedAudiences,
            delegation = delegation,
        )
    }

    internal suspend fun verifyInternal(
        now: Instant,
        sessionTranscript: DataItem?,
        nonce: String,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        transactionDataMap: Map<String, List<TransactionData<*>>>,
        queryData: Map<String, QueryData>,
        expectedAudience: String?,
        dcqlQuery: DcqlQuery,
        vpFormatsSupported: OpenID4VPVpFormatsSupported?,
        expectedAudiences: Set<String>?,
        delegation: DelegationPolicy? = null,
    ): List<VerifiedPresentation> {
        require(expectedAudience == null || expectedAudiences == null) {
            "Specify at most one of expectedAudience or expectedAudiences"
        }
        val verifiedPresentations = mutableListOf<VerifiedPresentation>()
        val presentationsByQueryId = mutableMapOf<String, MutableList<VerifiedPresentation>>()
        for ((credId, creds) in presentations) {
            val credQueryData = queryData[credId]
                ?: throw IllegalStateException("Unknown credential query id '$credId' in vp_token")
            if (creds.isEmpty()) {
                throw IllegalStateException("Empty presentation list for credential query '$credId' in vp_token")
            }
            if (!credQueryData.multiple && creds.size > 1) {
                throw IllegalStateException(
                    "Multiple presentations (${creds.size}) returned for credential query '$credId' with multiple=false"
                )
            }
            val transactionData = transactionDataMap[credId] ?: emptyList()
            val queryPresentations = presentationsByQueryId.getOrPut(credId) { mutableListOf() }
            for (credEncoded in creds) {
                when (credQueryData) {
                    is SdJwtQueryData -> {
                        val sdJwtFormat = if (vpFormatsSupported != null) {
                            vpFormatsSupported.sdJwtVc
                                ?: throw IllegalStateException(
                                    "Format '${OpenID4VPVpFormatsSupported.FORMAT_DC_SD_JWT}' is not in " +
                                        "vp_formats_supported"
                                )
                        } else {
                            null
                        }
                        val sdJwtVerified = VerificationUtil.verifySdJwtPresentation(
                            compactSerialization = credEncoded,
                            nonce = nonce,
                            documentTypeRepository = documentTypeRepository,
                            transactionData = transactionData,
                            identifier = credId,
                            now = now,
                            expectedAudience = expectedAudience,
                            keyBindingRequired = credQueryData.keyBindingRequired,
                            allowedSdJwtAlgorithms = sdJwtFormat?.sdJwtAlgValues,
                            allowedKbJwtAlgorithms = sdJwtFormat?.kbJwtAlgValues,
                            expectedAudiences = expectedAudiences,
                            delegation = delegation,
                        ) as JsonVerifiedPresentation
                        val matchesVct = sdJwtVerified.vct in credQueryData.vct ||
                            (documentTypeRepository != null &&
                                credQueryData.vct.any {
                                    documentTypeRepository.vctMatches(sdJwtVerified.vct, it)
                                })
                        if (!matchesVct) {
                            throw IllegalStateException(
                                "Presented SD-JWT vct '${sdJwtVerified.vct}' is not in allowed " +
                                    "vct_values ${credQueryData.vct} for query '$credId'"
                            )
                        }
                        verifiedPresentations.add(sdJwtVerified)
                        queryPresentations.add(sdJwtVerified)
                    }
                    is MdocQueryData -> {
                        val mdocFormat = if (vpFormatsSupported != null) {
                            val format = if (credQueryData.zkRequired) {
                                OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC_ZK
                            } else {
                                OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC
                            }
                            vpFormatsSupported.mdocFormatFor(format)
                                ?: throw IllegalStateException("Format '$format' is not in vp_formats_supported")
                        } else {
                            null
                        }
                        val transcript = sessionTranscript
                            ?: throw IllegalStateException("Missing sessionTranscript for mdoc query '$credId'")
                        val decodedDeviceResponse = try {
                            Cbor.decode(credEncoded.fromBase64Url())
                        } catch (e: IllegalArgumentException) {
                            throw IllegalStateException(
                                "Invalid base64url mdoc presentation for query '$credId'",
                                e,
                            )
                        }
                        val mdocVerifiedList = VerificationUtil.verifySingleDocMdocDeviceResponse(
                            now = now,
                            deviceResponse = decodedDeviceResponse,
                            sessionTranscript = transcript,
                            documentTypeRepository = documentTypeRepository,
                            zkSystemRepository = if (credQueryData.zkRequested) zkSystemRepository else null,
                            transactionData = transactionData,
                            vpTokenIdentifier = credId,
                            keyBindingRequired = credQueryData.keyBindingRequired,
                            mdocFormat = mdocFormat,
                        )
                        check(mdocVerifiedList.size == 1)
                        val mdocPresentation = mdocVerifiedList.single() as MdocVerifiedPresentation
                        if (credQueryData.keyBindingRequired && !mdocPresentation.keyBound) {
                            throw IllegalStateException(
                                "Key binding is required for query '$credId', but mdoc presentation is not key-bound"
                            )
                        }
                        if (!credQueryData.zkRequested && mdocPresentation.zkpUsed) {
                            throw IllegalStateException("Unexpected ZK presentation for non-ZK query '$credId'")
                        }
                        if (credQueryData.zkRequired && !mdocPresentation.zkpUsed) {
                            throw IllegalStateException("Expected ZK presentation for 'mso_mdoc_zk' query '$credId'")
                        }
                        if (mdocPresentation.zkpUsed &&
                            credQueryData.zkSystemSpecIds != null &&
                            mdocPresentation.zkSystemSpecId !in credQueryData.zkSystemSpecIds
                        ) {
                            throw IllegalStateException(
                                "Presented ZK system spec '${mdocPresentation.zkSystemSpecId}' is not in " +
                                    "allowed zk_system_type ${credQueryData.zkSystemSpecIds} for query '$credId'"
                            )
                        }
                        if (mdocPresentation.docType != credQueryData.docType) {
                            throw IllegalStateException(
                                "Presented mdoc docType '${mdocPresentation.docType}' does not match " +
                                    "requested docType '${credQueryData.docType}' for query '$credId'"
                            )
                        }
                        verifiedPresentations.add(mdocPresentation)
                        queryPresentations.add(mdocPresentation)
                    }
                }
            }
        }
        dcqlQuery.checkResponseSatisfiesQuery(
            presentationsByQueryId = presentationsByQueryId,
            documentTypeRepository = documentTypeRepository,
        )
        return verifiedPresentations
    }

    /**
     * Mutable DSL builder for constructing a [VpToken].
     */
    class Builder {
        private val presentations = mutableMapOf<String, MutableList<String>>()

        /**
         * Adds a raw encoded presentation string under [credentialQueryId].
         *
         * @param credentialQueryId the non-empty DCQL credential query identifier.
         * @param presentation the non-empty encoded presentation string.
         * @return this [Builder].
         */
        fun addPresentation(credentialQueryId: String, presentation: String) = apply {
            require(credentialQueryId.isNotEmpty()) { "credentialQueryId must not be empty" }
            require(presentation.isNotEmpty()) { "presentation must not be empty" }
            presentations.getOrPut(credentialQueryId) { mutableListOf() }.add(presentation)
        }

        /**
         * Encodes [deviceResponse] to CBOR + base64url and adds it under [credentialQueryId].
         *
         * @param credentialQueryId the non-empty DCQL credential query identifier.
         * @param deviceResponse the [DeviceResponse] to encode and add.
         * @return this [Builder].
         */
        fun addDeviceResponse(credentialQueryId: String, deviceResponse: DeviceResponse) = apply {
            val encoded = Cbor.encode(deviceResponse.toDataItem()).toBase64Url()
            addPresentation(credentialQueryId, encoded)
        }

        /**
         * Adds a keyless [SdJwt] compact serialization under [credentialQueryId].
         *
         * @param credentialQueryId the non-empty DCQL credential query identifier.
         * @param sdJwt the keyless [SdJwt] to add.
         * @return this [Builder].
         */
        fun addSdJwt(credentialQueryId: String, sdJwt: SdJwt) = apply {
            addPresentation(credentialQueryId, sdJwt.compactSerialization)
        }

        /**
         * Adds a key-bound [SdJwtKb] compact serialization under [credentialQueryId].
         *
         * @param credentialQueryId the non-empty DCQL credential query identifier.
         * @param sdJwtKb the key-bound [SdJwtKb] to add.
         * @return this [Builder].
         */
        fun addSdJwtKb(credentialQueryId: String, sdJwtKb: SdJwtKb) = apply {
            addPresentation(credentialQueryId, sdJwtKb.compactSerialization)
        }

        /**
         * Builds the immutable [VpToken].
         *
         * @return the constructed [VpToken].
         */
        fun build(): VpToken = fromPresentations(presentations)
    }

    companion object {
        /**
         * Constructs a [VpToken] from an immutable snapshot of [presentations].
         *
         * @param presentations map from DCQL credential query ID to non-empty presentation lists.
         * @return the constructed [VpToken].
         * @throws IllegalArgumentException if any key, list, or presentation string is empty.
         */
        @Throws(IllegalArgumentException::class)
        fun fromPresentations(presentations: Map<String, List<String>>): VpToken =
            VpToken(presentations = presentations.mapValues { (_, list) -> list.toList() })

        /**
         * Parses an OpenID4VP 1.0 Section 8.1 `vp_token` [JsonObject].
         *
         * Enforces that every map entry maps a non-empty credential query ID to a non-empty
         * [JsonArray] of non-empty string values (rejecting bare strings or non-string entries).
         *
         * @param json `vp_token` JSON object.
         * @return parsed [VpToken].
         * @throws IllegalArgumentException if any entry violates OpenID4VP 1.0 Section 8.1 encoding.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(json: JsonObject): VpToken {
            val parsed = buildMap {
                for ((credId, credValue) in json) {
                    require(credId.isNotEmpty()) {
                        "Credential query id in vp_token must not be empty"
                    }
                    val credsArray = credValue as? JsonArray
                        ?: throw IllegalArgumentException(
                            "Invalid presentation value for credential query '$credId' in vp_token: expected JSON array"
                        )
                    require(credsArray.isNotEmpty()) {
                        "Empty presentation list for credential query '$credId' in vp_token"
                    }
                    val entries = credsArray.map { entry ->
                        val prim = entry as? JsonPrimitive
                        require(prim != null && prim.isString && prim.content.isNotEmpty()) {
                            "Invalid presentation entry for credential query '$credId' in vp_token: " +
                                "expected non-empty string"
                        }
                        prim.content
                    }
                    put(credId, entries)
                }
            }
            return VpToken(presentations = parsed)
        }

        /**
         * Parses an OpenID4VP 1.0 Section 8.1 `vp_token` from a JSON string with bounded nesting depth.
         *
         * @param json JSON string representing the `vp_token` object.
         * @return parsed [VpToken].
         * @throws IllegalArgumentException if [json] is malformed, exceeds nesting depth, or
         *   violates Section 8.1 encoding rules.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJsonString(json: String): VpToken {
            val obj = try {
                Json.decodeFromStringBounded(JsonObject.serializer(), json)
            } catch (e: SerializationException) {
                throw IllegalArgumentException("Invalid vp_token JSON", e)
            }
            return fromJson(obj)
        }
    }
}

/**
 * Builds a [VpToken] using [VpToken.Builder].
 *
 * @param builderAction configuration block invoked on [VpToken.Builder].
 * @return the constructed [VpToken].
 * @throws IllegalArgumentException if any added credential query ID or presentation is empty.
 */
@Throws(IllegalArgumentException::class)
inline fun buildVpToken(
    builderAction: VpToken.Builder.() -> Unit,
): VpToken {
    val builder = VpToken.Builder()
    builder.builderAction()
    return builder.build()
}
