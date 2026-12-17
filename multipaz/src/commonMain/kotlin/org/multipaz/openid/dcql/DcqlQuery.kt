package org.multipaz.openid.dcql

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.isNotEmpty
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonArray
import kotlinx.serialization.json.addJsonObject
import org.multipaz.cbor.CborInt
import org.multipaz.claim.Claim
import org.multipaz.claim.findMatchingClaim
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.credential.Credential
import org.multipaz.crypto.EcCurve
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.presentment.FaceMatchingMode
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.PresentmentCredentialMatchSourceOpenID4VP
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.PresentmentUseCase
import org.multipaz.presentment.PresentmentUseCaseSolution
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.canSatisfyChv1
import org.multipaz.presentment.isChv1Claim
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.RequestedClaim
import org.multipaz.request.Requester
import org.multipaz.request.RequesterIdentity
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.sdjwt.credential.computeAdditionalDisclosedClaims
import org.multipaz.util.Logger
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.generateAllPaths
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerifiedPresentation
import kotlin.coroutines.cancellation.CancellationException

private data class QueryResponse(
    val credentialQuery: DcqlCredentialQuery,
    val credentialSetQuery: DcqlCredentialSetQuery?,

    val matches: List<QueryResponseMatch>
)

private data class QueryResponseMatch(
    val credential: Credential,
    val claims: Map<RequestedClaim, Claim>,
    val additionalDisclosedClaims: List<Claim> = emptyList(),
    val transactionData: List<TransactionData<*>>,
    val faceMatchNeeded: Boolean = false,
    val chv1Requested: Boolean = false,
)

private fun hasMatchingZkSystem(
    zkSystemSpecs: List<ZkSystemSpec>,
    presentmentSource: PresentmentSource,
    requestedClaims: List<RequestedClaim>,
): Boolean {
    val zkRepo = presentmentSource.zkSystemRepository ?: return false
    return zkSystemSpecs.groupBy { it.system }.any { (systemName, specsForSystem) ->
        val zkSystem = zkRepo.lookup(systemName) ?: return@any false
        zkSystem.getMatchingSystemSpec(specsForSystem, requestedClaims) != null
    }
}

internal suspend fun credentialSatisfiesVpFormats(
    credential: Credential,
    format: String,
    vpFormatsSupported: OpenID4VPVpFormatsSupported?,
): Boolean {
    if (vpFormatsSupported == null) {
        return true
    }
    return when (format) {
        OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC,
        OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC_ZK -> {
            val mdocFormat = vpFormatsSupported.mdocFormatFor(format) ?: return false
            if (credential !is MdocCredential) {
                return false
            }
            if (mdocFormat.issuerAuthAlgValues != null) {
                val algItem = credential.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]
                    as? CborInt ?: return false
                val algLong = algItem.asNumber
                if (algLong !in Int.MIN_VALUE..Int.MAX_VALUE) {
                    return false
                }
                val issuerLeafKey = credential.issuerCertChain.certificates.firstOrNull()?.publicKey
                if (!OpenID4VPVpFormatsSupported.matchesCoseAlgorithm(
                        wireAlgId = algLong.toInt(),
                        publicKey = issuerLeafKey,
                        allowedAlgIds = mdocFormat.issuerAuthAlgValues,
                    )
                ) {
                    return false
                }
            }
            if (credential is KeyBoundMdocCredential && mdocFormat.deviceAuthAlgValues != null) {
                val keyInfo = credential.secureArea.getKeyInfo(credential.alias)
                if (OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                        keyAlgorithm = keyInfo.algorithm,
                        publicKey = keyInfo.publicKey,
                        allowedAlgIds = mdocFormat.deviceAuthAlgValues,
                    ) == null
                ) {
                    return false
                }
            }
            true
        }
        OpenID4VPVpFormatsSupported.FORMAT_DC_SD_JWT -> {
            val sdJwtFormat = vpFormatsSupported.sdJwtVc ?: return false
            if (credential !is SdJwtVcCredential) {
                return false
            }
            if (sdJwtFormat.sdJwtAlgValues != null) {
                val sdJwt = try {
                    SdJwt.fromCompactSerialization(credential.issuerProvidedData.decodeToString())
                } catch (_: IllegalArgumentException) {
                    return false
                }
                val issuerAlg = (sdJwt.jwtHeader["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: return false
                val issuerLeafKey = sdJwt.x5c?.certificates?.firstOrNull()?.publicKey
                if (!OpenID4VPVpFormatsSupported.matchesJoseAlgorithm(
                        wireAlg = issuerAlg,
                        publicKey = issuerLeafKey,
                        allowedAlgs = sdJwtFormat.sdJwtAlgValues,
                    )
                ) {
                    return false
                }
            }
            if (credential is KeyBoundSdJwtVcCredential && sdJwtFormat.kbJwtAlgValues != null) {
                val keyInfo = credential.secureArea.getKeyInfo(credential.alias)
                if (OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                        keyAlgorithm = keyInfo.algorithm,
                        publicKey = keyInfo.publicKey,
                        allowedAlgs = sdJwtFormat.kbJwtAlgValues,
                    ) == null
                ) {
                    return false
                }
            }
            true
        }
        else -> false
    }
}

private fun DcqlCredentialSetOption.isSatisfied(
    credentialQueryIdToResponse: MutableMap<String, QueryResponse>
): Boolean {
    for (id in credentialIds) {
        val queryResponse = credentialQueryIdToResponse[id]
        if (queryResponse == null || queryResponse.matches.isEmpty()) {
            return false
        }
    }
    return true
}


/**
 * DCQL (Digital Credentials Query Language) top-level query.
 *
 * Use [Companion.fromJson] to construct an instance from JSON and [execute] to
 * select credentials which satisfy the query.
 *
 * Reference: OpenID4VP 1.0 Section 6.
 *
 * @property credentialQueries list of Credential Queries.
 * @property credentialSetQueries list of Credential Set Queries.
 */
data class DcqlQuery(
    val credentialQueries: List<DcqlCredentialQuery>,
    val credentialSetQueries: List<DcqlCredentialSetQuery>
) {

    /**
     * Serializes the DCQL query to a JSON object.
     *
     * @return a [JsonObject] representing the DCQL query.
     */
    fun toJson(): JsonObject = buildJsonObject {
        putJsonArray("credentials") {
            credentialQueries.forEach { query ->
                add(query.toJson())
            }
        }
        if (credentialSetQueries.isNotEmpty()) {
            putJsonArray("credential_sets") {
                credentialSetQueries.forEach { setQuery ->
                    add(setQuery.toJson())
                }
            }
        }
    }

    /**
     * Executes the DCQL query.
     *
     * If successful, this returns a [PresentmentData] which can be used in
     * an user interface for the user to select which combination of credentials to return, see
     * [Consent] composable in `multipaz-compose` and [Consent] view in `multipaz-swift` for examples
     * of how to do this.
     *
     * If the query cannot be satisfied, [DcqlCredentialQueryException] is thrown.
     *
     * @param presentmentSource the [PresentmentSource] to use as a source of truth for presentment.
     * @param keyAgreementPossible if non-empty, a credential using Key Agreement may be returned provided
     *  its private key is using one of the given curves.
     * @param transactionDataMap list of transaction data for each queried document by query id.
     * @param requesterIdentities identities presented by the verifier in signed requests.
     * @param appId optional application identifier of the caller.
     * @param origin optional origin of the caller.
     * @param vpFormatsSupported optional verifier `vp_formats_supported` constraints from
     *   `client_metadata`, or `null` to skip format/algorithm filtering.
     * @return the resulting [PresentmentData] if the query was successful.
     * @throws [DcqlCredentialQueryException] if it's not possible satisfy the query.
     */
    @Throws(DcqlCredentialQueryException::class, CancellationException::class)
    suspend fun execute(
        presentmentSource: PresentmentSource,
        keyAgreementPossible: List<EcCurve> = emptyList(),
        transactionDataMap: Map<String, List<TransactionData<*>>> = emptyMap(),
        requesterIdentities: List<RequesterIdentity> = emptyList(),
        appId: String? = null,
        origin: String? = null,
        vpFormatsSupported: OpenID4VPVpFormatsSupported? = null,
    ): PresentmentData {
        val trustedIdentityCache = mutableMapOf<RequesterIdentity, Boolean>()
        suspend fun isTrustedIdentity(identity: RequesterIdentity): Boolean {
            return trustedIdentityCache.getOrPut(identity) {
                presentmentSource.resolveTrust(
                    Requester(
                        requesterIdentities = listOf(identity),
                        appId = appId,
                        origin = origin,
                    )
                ) != null
            }
        }
        val faceMatchingModeCache = mutableMapOf<String, FaceMatchingMode>()
        suspend fun getOrComputeFaceMatchingMode(credential: Credential): FaceMatchingMode {
            return faceMatchingModeCache.getOrPut(credential.document.identifier) {
                presentmentSource.getFaceMatchingMode(
                    credential = credential,
                    requesterIdentities = requesterIdentities
                )
            }
        }

        val credentialQueryIdToResponse = mutableMapOf<String, QueryResponse>()
        for (credentialQuery in credentialQueries) {
            if (vpFormatsSupported != null && !vpFormatsSupported.supportsFormat(credentialQuery.format)) {
                credentialQueryIdToResponse[credentialQuery.id] = QueryResponse(
                    credentialQuery = credentialQuery,
                    credentialSetQuery = null,
                    matches = emptyList(),
                )
                continue
            }
            val txForQuery = transactionDataMap[credentialQuery.id] ?: emptyList()
            val isZk = credentialQuery.format == "mso_mdoc_zk"
            val zkSystemSpecs = if (isZk) credentialQuery.parseZkSystemSpecs() else emptyList()
            val allowKeyless = !credentialQuery.keyBindingRequired &&
                !isZk &&
                txForQuery.isEmpty() &&
                credentialQuery.mdocDocType != "org.iso.18013.5.1.mDL"
            fun matchesQueryMeta(cred: Credential): Boolean = when (credentialQuery.format) {
                "mso_mdoc", "mso_mdoc_zk" -> when (cred) {
                    is KeyBoundMdocCredential -> cred.docType == credentialQuery.mdocDocType
                    is KeylessMdocCredential -> allowKeyless && cred.docType == credentialQuery.mdocDocType
                    else -> false
                }
                "dc+sd-jwt" -> when (cred) {
                    is KeyBoundSdJwtVcCredential ->
                        credentialQuery.vctValues!!.contains(cred.vct) ||
                            cred.otherVcts.any { credentialQuery.vctValues.contains(it) }
                    is KeylessSdJwtVcCredential -> allowKeyless && (
                        credentialQuery.vctValues!!.contains(cred.vct) ||
                            cred.otherVcts.any { credentialQuery.vctValues.contains(it) }
                        )
                    else -> false
                }
                else -> false
            }
            suspend fun matchesIssuerIdentifiers(cred: Credential): Boolean {
                if (!credentialQuery.hasTrustedAuthorities) {
                    return true
                }
                if (credentialQuery.issuerIdentifiers.isEmpty()) {
                    return false
                }
                val credIssuerCertChain = when (cred) {
                    is MdocCredential -> cred.issuerCertChain
                    is SdJwtVcCredential -> try {
                        cred.getIssuerCertChain()
                    } catch (_: IllegalArgumentException) {
                        null
                    }
                    else -> null
                } ?: return false
                val requiredIssuerIdentifiers = credentialQuery.issuerIdentifiers.toSet()
                return credIssuerCertChain.certificates.any { cert ->
                    cert.authorityKeyIdentifier?.let { aki ->
                        requiredIssuerIdentifiers.contains(aki)
                    } ?: false
                }
            }
            val credsSatisfyingMeta = when (credentialQuery.format) {
                "mso_mdoc", "mso_mdoc_zk" -> {
                    val ret = mutableListOf<Credential>()
                    for (documentId in presentmentSource.documentStore.listDocumentIds()) {
                        val document =
                            presentmentSource.documentStore.lookupDocument(documentId) ?: continue
                        val certifiedCreds = document.getCertifiedCredentials()
                        val keyBoundCandidates = certifiedCreds.filter {
                            it is KeyBoundMdocCredential && matchesQueryMeta(it)
                        }
                        val matched = keyBoundCandidates.find {
                            matchesIssuerIdentifiers(it) &&
                                credentialSatisfiesVpFormats(it, credentialQuery.format, vpFormatsSupported)
                        } ?: if (allowKeyless) {
                            certifiedCreds.find {
                                it is KeylessMdocCredential &&
                                    matchesQueryMeta(it) &&
                                    matchesIssuerIdentifiers(it) &&
                                    credentialSatisfiesVpFormats(it, credentialQuery.format, vpFormatsSupported)
                            }
                        } else {
                            null
                        }
                        if (matched != null) {
                            ret.add(matched)
                        }
                    }
                    ret
                }

                "dc+sd-jwt" -> {
                    val ret = mutableListOf<Credential>()
                    for (documentId in presentmentSource.documentStore.listDocumentIds()) {
                        val document =
                            presentmentSource.documentStore.lookupDocument(documentId) ?: continue
                        val certifiedCreds = document.getCertifiedCredentials()
                        val keyBoundCandidates = certifiedCreds.filter {
                            it is KeyBoundSdJwtVcCredential && matchesQueryMeta(it)
                        }
                        val matched = keyBoundCandidates.find {
                            matchesIssuerIdentifiers(it) &&
                                credentialSatisfiesVpFormats(it, credentialQuery.format, vpFormatsSupported)
                        } ?: if (allowKeyless) {
                            certifiedCreds.find {
                                it is KeylessSdJwtVcCredential &&
                                    matchesQueryMeta(it) &&
                                    matchesIssuerIdentifiers(it) &&
                                    credentialSatisfiesVpFormats(it, credentialQuery.format, vpFormatsSupported)
                            }
                        } else {
                            null
                        }
                        if (matched != null) {
                            ret.add(matched)
                        }
                    }
                    ret
                }

                else -> emptyList()
            }

            // Zero-Knowledge Proofs (via Longfellow) currently only support ECDSA, so key agreement (MACing) cannot be used.
            val effectiveKeyAgreementPossible = if (credentialQuery.format == "mso_mdoc_zk") {
                emptyList()
            } else {
                keyAgreementPossible
            }

            // Filter candidate credentials by readerIdentifiers against trust-verified requester identities.
            var cachedTrustedIdentities: List<RequesterIdentity>? = null
            val credsSatisfyingReader = credsSatisfyingMeta.filter { cred ->
                val readerIdentifiers = cred.document.readerIdentifiers
                if (readerIdentifiers.isEmpty()) {
                    true
                } else {
                    val trustedIdentities = cachedTrustedIdentities ?: requesterIdentities.filter {
                        isTrustedIdentity(it)
                    }.also { cachedTrustedIdentities = it }
                    if (trustedIdentities.isEmpty()) {
                        false
                    } else {
                        val requiredReaderIdentifiers = readerIdentifiers.toSet()
                        trustedIdentities.any { requesterIdentity ->
                            requesterIdentity.certChain.certificates.any { cert ->
                                cert.authorityKeyIdentifier?.let { aki ->
                                    requiredReaderIdentifiers.contains(aki)
                                } ?: false
                            }
                        }
                    }
                }
            }

            val matches = mutableListOf<QueryResponseMatch>()
            suspend fun buildCandidateMatch(
                cred: Credential,
                matchingClaimValues: Map<RequestedClaim, Claim>,
                chv1Matched: Boolean,
            ): QueryResponseMatch? {
                for (transaction in txForQuery) {
                    if (!transaction.isApplicable(cred)) {
                        return null
                    }
                }
                if (isZk && (txForQuery.isNotEmpty() ||
                        !hasMatchingZkSystem(
                            zkSystemSpecs = zkSystemSpecs,
                            presentmentSource = presentmentSource,
                            requestedClaims = matchingClaimValues.keys.filterIsInstance<MdocRequestedClaim>(),
                        ))
                ) {
                    return null
                }
                val credential = presentmentSource.selectCredentialFiltered(
                    document = cred.document,
                    requestedClaims = matchingClaimValues.keys.toList(),
                    keyAgreementPossible = effectiveKeyAgreementPossible,
                    credential = cred,
                    keyBindingRequired = !allowKeyless,
                    predicate = { candidate ->
                        matchesQueryMeta(candidate) &&
                            matchesIssuerIdentifiers(candidate) &&
                            credentialSatisfiesVpFormats(candidate, credentialQuery.format, vpFormatsSupported)
                    },
                ) ?: return null
                if (!matchesQueryMeta(credential) ||
                    !matchesIssuerIdentifiers(credential) ||
                    !credentialSatisfiesVpFormats(credential, credentialQuery.format, vpFormatsSupported)
                ) {
                    return null
                }
                val additionalDisclosedClaims = if (credential is SdJwtVcCredential) {
                    val requestedPaths = matchingClaimValues.keys
                        .filterIsInstance<JsonRequestedClaim>()
                        .map { it.claimPath }
                    credential.computeAdditionalDisclosedClaims(
                        requestedPaths = requestedPaths,
                        documentTypeRepository = presentmentSource.documentTypeRepository,
                    )
                } else {
                    emptyList()
                }
                val faceMatchingMode = getOrComputeFaceMatchingMode(credential)
                val faceMatchNeeded = when (faceMatchingMode) {
                    FaceMatchingMode.NEVER -> false
                    FaceMatchingMode.ALWAYS -> true
                    FaceMatchingMode.ONLY_IF_REQUESTED -> chv1Matched
                }
                return QueryResponseMatch(
                    credential = credential,
                    claims = matchingClaimValues,
                    additionalDisclosedClaims = additionalDisclosedClaims,
                    transactionData = txForQuery,
                    faceMatchNeeded = faceMatchNeeded,
                    chv1Requested = chv1Matched,
                )
            }
            // We sort on displayName b/c otherwise it's sorted on Document.identifier which can be unpredictable
            for (cred in credsSatisfyingReader.sortedBy { it.document.displayName }) {
                val claimsInCredential = try {
                    cred.getClaims(documentTypeRepository = presentmentSource.documentTypeRepository)
                } catch (err: IllegalStateException) {
                    Logger.e(TAG,
                        "Error reading claims: '${cred.document.identifier}.${cred.identifier}'", err)
                    listOf()
                }
                if (credentialQuery.claimSets.isEmpty()) {
                    var didNotMatch = false
                    var chv1Matched = false
                    val matchingClaimValues = mutableMapOf<RequestedClaim, Claim>()
                    for (requestedClaim in credentialQuery.claims) {
                        if (isChv1Claim(requestedClaim)) {
                            val faceMatchingMode = getOrComputeFaceMatchingMode(cred)
                            if (canSatisfyChv1(cred, presentmentSource, faceMatchingMode)) {
                                chv1Matched = true
                            } else {
                                Logger.w(TAG, "Cannot satisfy requested claim $requestedClaim")
                                didNotMatch = true
                                break
                            }
                        } else {
                            val matchingCredentialClaimValue = claimsInCredential.findMatchingClaim(requestedClaim)
                            if (matchingCredentialClaimValue != null) {
                                matchingClaimValues[requestedClaim] = matchingCredentialClaimValue
                            } else {
                                Logger.w(TAG, "Error resolving requested claim $requestedClaim")
                                didNotMatch = true
                                break
                            }
                        }
                    }
                    if (!didNotMatch) {
                        buildCandidateMatch(cred, matchingClaimValues, chv1Matched)?.let {
                            // All claims matched, we have a candidate
                            matches.add(it)
                        }
                    }
                } else {
                    // Go through all the claim sets, one at a time, pick the first to match
                    for (claimSet in credentialQuery.claimSets) {
                        var didNotMatch = false
                        var chv1Matched = false
                        val matchingClaimValues = mutableMapOf<RequestedClaim, Claim>()
                        for (claimId in claimSet.claimIdentifiers) {
                            val requestedClaim = credentialQuery.claimIdToClaim[claimId]
                            if (requestedClaim == null) {
                                didNotMatch = true
                                break
                            }
                            if (isChv1Claim(requestedClaim)) {
                                val faceMatchingMode = getOrComputeFaceMatchingMode(cred)
                                if (canSatisfyChv1(cred, presentmentSource, faceMatchingMode)) {
                                    chv1Matched = true
                                } else {
                                    didNotMatch = true
                                    break
                                }
                            } else {
                                val credentialClaimValue = claimsInCredential.findMatchingClaim(requestedClaim)
                                if (credentialClaimValue != null) {
                                    matchingClaimValues[requestedClaim] = credentialClaimValue
                                } else {
                                    didNotMatch = true
                                    break
                                }
                            }
                        }
                        if (!didNotMatch) {
                            val candidate = buildCandidateMatch(cred, matchingClaimValues, chv1Matched)
                            if (candidate != null) {
                                // All claims matched, we have a candidate
                                matches.add(candidate)
                                break
                            }
                        }
                    }
                }
            }
            credentialQueryIdToResponse[credentialQuery.id] = QueryResponse(
                credentialQuery = credentialQuery,
                credentialSetQuery = null,
                matches = matches
            )
        }

        val useCases = mutableListOf<PresentmentUseCase>()
        if (credentialSetQueries.isEmpty()) {
            // From 6.4.2. Selecting Credentials:
            //
            //   If credential_sets is not provided, the Verifier requests presentations for
            //   all Credentials in credentials to be returned.
            //
            for ((_, response) in credentialQueryIdToResponse) {
                if (response.matches.isEmpty()) {
                    throw DcqlCredentialQueryException(
                        "No matches for credential query with id ${response.credentialQuery.id}"
                    )
                }
                val solutions = response.matches.map { match ->
                    PresentmentUseCaseSolution(
                        listOf(
                            PresentmentCredentialMatch(
                                credential = match.credential,
                                claims = match.claims,
                                source = PresentmentCredentialMatchSourceOpenID4VP(
                                    credentialQuery = response.credentialQuery,
                                ),
                                transactionData = match.transactionData,
                                faceMatchNeeded = match.faceMatchNeeded,
                                chv1Requested = match.chv1Requested,
                                additionalDisclosedClaims = match.additionalDisclosedClaims,
                            )
                        )
                    )
                }
                useCases.add(
                    PresentmentUseCase(
                        optional = false,
                        solutions = solutions,
                        allowMultiple = response.credentialQuery.multiple
                    )
                )
            }
        } else {
            // From 6.4.2. Selecting Credentials:
            //
            //   Otherwise, the Verifier requests presentations of Credentials to be returned satisfying
            //
            //     - all of the Credential Set Queries in the credential_sets array where the
            //       required attribute is true or omitted, and
            //     - optionally, any of the other Credential Set Queries.
            //
            for (csq in credentialSetQueries) {
                val solutions = mutableListOf<PresentmentUseCaseSolution>()
                var satisfiedCsq = false
                csq.options.forEachIndexed { optionIndex, option ->
                    if (option.isSatisfied(credentialQueryIdToResponse)) {
                        val paths = try {
                            option.credentialIds
                                .map { credentialQueryIdToResponse[it]!!.matches.size }
                                .generateAllPaths()
                        } catch (e: IllegalArgumentException) {
                            throw DcqlCredentialQueryException(
                                "Too many credential combinations for credential_set query: ${e.message}"
                            )
                        }
                        for (path in paths) {
                            val matches = path.mapIndexed { index, n ->
                                val credentialId = option.credentialIds[index]
                                val response = credentialQueryIdToResponse[credentialId]!!
                                val match = response.matches[n]
                                PresentmentCredentialMatch(
                                    credential = match.credential,
                                    claims = match.claims,
                                    source = PresentmentCredentialMatchSourceOpenID4VP(
                                        credentialQuery = response.credentialQuery,
                                    ),
                                    transactionData = match.transactionData,
                                    faceMatchNeeded = match.faceMatchNeeded,
                                    chv1Requested = match.chv1Requested,
                                    additionalDisclosedClaims = match.additionalDisclosedClaims,
                                )
                            }
                            solutions.add(PresentmentUseCaseSolution(matches, optionIndex = optionIndex))
                        }
                        satisfiedCsq = true
                    }
                }
                if (!satisfiedCsq && csq.required) {
                    throw DcqlCredentialQueryException(
                        "No credentials match required credential_set query"
                    )
                }
                if (solutions.isNotEmpty()) {
                    val allowMultiple = csq.options.any { option ->
                        option.credentialIds.any { credentialQueryIdToResponse[it]?.credentialQuery?.multiple == true }
                    }
                    useCases.add(
                        PresentmentUseCase(
                            optional = !csq.required,
                            solutions = solutions,
                            allowMultiple = allowMultiple
                        )
                    )
                }
            }
        }
        return PresentmentData(
            useCases = useCases,
        )
    }

    /**
     * Verifies that [presentationsByQueryId] satisfies all constraints of this DCQL query:
     * - Every returned query ID exists in [credentialQueries].
     * - Every returned query ID has at least one presentation, and at most one when `multiple` is `false`.
     * - Every presentation matches its [DcqlCredentialQuery]'s format, type (`vct` or `docType`), and
     *   requested `claims` / `claim_sets`.
     * - All required credentials (or required [credentialSetQueries] options) are fulfilled.
     *
     * @param presentationsByQueryId map from DCQL credential query ID to the verified presentations
     *   returned for that query.
     * @param enforceClaimConstraints whether to validate each presentation against its query's
     *   format, credential type, and requested claims or claim sets.
     * @param documentTypeRepository optional [DocumentTypeRepository] used to resolve `vct` aliases
     *   when checking claim constraints.
     * @throws IllegalStateException if any constraint is violated.
     */
    fun checkResponseSatisfiesQuery(
        presentationsByQueryId: Map<String, List<VerifiedPresentation>>,
        enforceClaimConstraints: Boolean = true,
        documentTypeRepository: DocumentTypeRepository? = null,
    ) {
        val queryById = credentialQueries.associateBy { it.id }
        for ((queryId, presentations) in presentationsByQueryId) {
            val credQuery = queryById[queryId]
                ?: throw IllegalStateException("Unknown credential query id '$queryId'")
            if (presentations.isEmpty()) {
                throw IllegalStateException("Empty presentation list for credential query '$queryId'")
            }
            if (!credQuery.multiple && presentations.size > 1) {
                throw IllegalStateException(
                    "Multiple presentations (${presentations.size}) returned for credential query '$queryId' with multiple=false"
                )
            }
            if (enforceClaimConstraints) {
                for (presentation in presentations) {
                    credQuery.checkPresentationMatches(presentation, documentTypeRepository)
                }
            }
        }
        if (credentialSetQueries.isEmpty()) {
            for (credQuery in credentialQueries) {
                if (presentationsByQueryId[credQuery.id].isNullOrEmpty()) {
                    throw IllegalStateException(
                        "Required credential query '${credQuery.id}' was not fulfilled"
                    )
                }
            }
        } else {
            for (csq in credentialSetQueries) {
                if (csq.required) {
                    val satisfied = csq.options.any { option ->
                        option.credentialIds.all { !presentationsByQueryId[it].isNullOrEmpty() }
                    }
                    if (!satisfied) {
                        throw IllegalStateException("Required credential_set was not fulfilled")
                    }
                }
            }
        }
    }

    companion object {
        private const val TAG = "DcqlQuery"
        private const val MAX_JSON_DEPTH = 32
        private const val MAX_JSON_NODES = 10_000
        private const val MAX_PATH_SEGMENTS = 32
        private val DCQL_ID_REGEX = Regex("^[a-zA-Z0-9_-]+$")

        private fun requireNonEmptyString(
            obj: JsonObject,
            key: String,
            context: String,
        ): String {
            val elem = obj[key]
                ?: throw IllegalArgumentException("Missing '$key' in $context")
            return requireNonEmptyStringElement(elem, key, context)
        }

        private fun requireNonEmptyStringElement(
            elem: JsonElement,
            fieldName: String,
            context: String,
        ): String {
            val prim = elem as? JsonPrimitive
            require(prim != null && prim.isString && prim.content.isNotEmpty()) {
                "'$fieldName' must be a non-empty string in $context"
            }
            return prim.content
        }

        private fun optionalBoolean(
            obj: JsonObject,
            key: String,
            context: String,
        ): Boolean? {
            val elem = obj[key] ?: return null
            val prim = elem as? JsonPrimitive
            val bool = prim?.takeIf { !it.isString }?.booleanOrNull
                ?: throw IllegalArgumentException("'$key' must be a boolean in $context")
            return bool
        }

        private fun validateJsonBounds(root: JsonElement) {
            val stack = ArrayDeque<Pair<JsonElement, Int>>()
            stack.addLast(root to 1)
            var nodeCount = 0
            while (stack.isNotEmpty()) {
                val (elem, depth) = stack.removeLast()
                nodeCount++
                require(nodeCount <= MAX_JSON_NODES) {
                    "DCQL query exceeds maximum JSON node count of $MAX_JSON_NODES"
                }
                require(depth <= MAX_JSON_DEPTH) {
                    "DCQL query exceeds maximum JSON nesting depth of $MAX_JSON_DEPTH"
                }
                when (elem) {
                    is JsonObject -> elem.values.forEach { stack.addLast(it to (depth + 1)) }
                    is JsonArray -> elem.forEach { stack.addLast(it to (depth + 1)) }
                    else -> {}
                }
            }
        }

        /**
         * Parses a DCQL according to OpenID4VP.
         *
         * Reference: OpenID4VP 1.0 Section 6
         *
         * @param dcql a JSON string with the DCQL.
         * @return a [DcqlQuery] object
         * @throws IllegalArgumentException if the given DCQL isn't well-formed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJsonString(dcql: String): DcqlQuery =
            fromJson(Json.decodeFromStringBounded(JsonObject.serializer(), dcql))

        /**
         * Parses a DCQL according to OpenID4VP.
         *
         * Reference: OpenID4VP 1.0 Section 6.
         *
         * @param dcql a [JsonObject] with the DCQL.
         * @return a [DcqlQuery] object
         * @throws IllegalArgumentException if the given DCQL isn't well-formed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(dcql: JsonObject): DcqlQuery {
            validateJsonBounds(dcql)
            val dcqlCredentialQueries = mutableListOf<DcqlCredentialQuery>()
            val dcqlCredentialSetQueries = mutableListOf<DcqlCredentialSetQuery>()
            val seenCredentialIds = mutableSetOf<String>()

            val credentials = dcql["credentials"] as? JsonArray
                ?: throw IllegalArgumentException("Missing or non-array 'credentials' in DCQL query")
            require(credentials.isNotEmpty()) {
                "'credentials' must not be empty in DCQL query"
            }
            for (credential in credentials) {
                val c = credential as? JsonObject
                    ?: throw IllegalArgumentException("Each entry in 'credentials' must be a JSON object")
                val id = requireNonEmptyString(c, "id", "credential query")
                require(DCQL_ID_REGEX.matches(id)) {
                    "Invalid credential query id '$id': must match ^[a-zA-Z0-9_-]+$"
                }
                require(seenCredentialIds.add(id)) {
                    "Duplicate credential query id '$id'"
                }
                val format = requireNonEmptyString(c, "format", "credential query '$id'")
                val meta = c["meta"] as? JsonObject
                    ?: throw IllegalArgumentException("Missing or non-object 'meta' in credential query '$id'")
                var mdocDocType: String? = null
                var vctValues: List<String>? = null
                when (format) {
                    "mso_mdoc", "mso_mdoc_zk" -> {
                        mdocDocType = requireNonEmptyString(
                            meta,
                            "doctype_value",
                            "meta of credential query '$id'",
                        )
                        meta["zk_system_type"]?.let { zkElem ->
                            val zkArray = zkElem as? JsonArray
                                ?: throw IllegalArgumentException(
                                    "'meta.zk_system_type' in credential query '$id' must be a JSON array"
                                )
                            zkArray.forEach { specElem ->
                                val specObj = specElem as? JsonObject
                                    ?: throw IllegalArgumentException(
                                        "'meta.zk_system_type' entry in credential query '$id' " +
                                            "must be a JSON object"
                                    )
                                requireNonEmptyString(
                                    specObj,
                                    "id",
                                    "'meta.zk_system_type' entry in credential query '$id'",
                                )
                            }
                        }
                    }
                    "dc+sd-jwt" -> {
                        val vctArr = meta["vct_values"] as? JsonArray
                            ?: throw IllegalArgumentException(
                                "Missing or non-array 'meta.vct_values' in credential query '$id'"
                            )
                        require(vctArr.isNotEmpty()) {
                            "'meta.vct_values' must not be empty in credential query '$id'"
                        }
                        vctValues = vctArr.map {
                            requireNonEmptyStringElement(it, "meta.vct_values", "credential query '$id'")
                        }
                    }
                    else -> {
                        throw IllegalArgumentException("Credential format $format is not supported")
                    }
                }

                val dcqlClaims = mutableListOf<RequestedClaim>()
                val dcqlClaimIdToClaim = mutableMapOf<String, RequestedClaim>()
                val dcqlClaimSets = mutableListOf<DcqlClaimSet>()

                val claimsElem = c["claims"]
                if (claimsElem != null) {
                    val claims = claimsElem as? JsonArray
                        ?: throw IllegalArgumentException("'claims' must be a JSON array in credential query '$id'")
                    for (claim in claims) {
                        val cl = claim as? JsonObject
                            ?: throw IllegalArgumentException(
                                "Each claim in 'claims' must be a JSON object in credential query '$id'"
                            )
                        val claimIdElem = cl["id"]
                        val claimId = if (claimIdElem != null) {
                            val claimIdStr = requireNonEmptyStringElement(
                                claimIdElem,
                                "id",
                                "claim of credential query '$id'",
                            )
                            require(DCQL_ID_REGEX.matches(claimIdStr)) {
                                "Invalid claim id '$claimIdStr' in credential query '$id'"
                            }
                            require(!dcqlClaimIdToClaim.containsKey(claimIdStr)) {
                                "Duplicate claim id '$claimIdStr' in credential query '$id'"
                            }
                            claimIdStr
                        } else {
                            null
                        }
                        val path = cl["path"] as? JsonArray
                            ?: throw IllegalArgumentException(
                                "Missing or non-array 'path' in claim for credential query '$id'"
                            )
                        require(path.isNotEmpty() && path.size <= MAX_PATH_SEGMENTS) {
                            "Claim 'path' must contain between 1 and $MAX_PATH_SEGMENTS segments in credential query '$id'"
                        }
                        val values = cl["values"]?.let { elem ->
                            val arr = elem as? JsonArray
                                ?: throw IllegalArgumentException(
                                    "'values' must be a JSON array in credential query '$id'"
                                )
                            require(arr.isNotEmpty()) {
                                "'values' must not be empty in credential query '$id'"
                            }
                            for (v in arr) {
                                require(v is JsonPrimitive && v !is JsonNull) {
                                    "Each entry in 'values' must be a JSON string, boolean, or number in '$id'"
                                }
                                if (!v.isString && v.booleanOrNull == null) {
                                    val num = v.doubleOrNull
                                    require(num != null && num.isFinite()) {
                                        "Invalid numeric entry in 'values' for credential query '$id'"
                                    }
                                }
                            }
                            arr
                        }
                        val mdocIntentToRetain = optionalBoolean(
                            cl,
                            "intent_to_retain",
                            "claim in credential query '$id'",
                        )
                        val requestedClaim = if (mdocDocType != null) {
                            require(path.size == 2) {
                                "mdoc claim 'path' must have exactly 2 segments in credential query '$id'"
                            }
                            val nsPrim = path[0] as? JsonPrimitive
                            val dePrim = path[1] as? JsonPrimitive
                            require(nsPrim != null && nsPrim.isString && dePrim != null && dePrim.isString) {
                                "mdoc claim 'path' segments must be strings in credential query '$id'"
                            }
                            MdocRequestedClaim(
                                id = claimId,
                                docType = mdocDocType,
                                namespaceName = nsPrim.content,
                                dataElementName = dePrim.content,
                                intentToRetain = mdocIntentToRetain ?: false,
                                values = values
                            )
                        } else {
                            val firstPrim = path[0] as? JsonPrimitive
                            require(firstPrim != null && firstPrim.isString) {
                                "First JSON claim 'path' segment must be a string in credential query '$id'"
                            }
                            for (i in 1 until path.size) {
                                when (val seg = path[i]) {
                                    is JsonNull -> Unit
                                    is JsonPrimitive -> {
                                        val isValidIndex =
                                            !seg.isString &&
                                                seg.longOrNull != null &&
                                                seg.longOrNull!! in 0L..Int.MAX_VALUE.toLong()
                                        require(seg.isString || isValidIndex) {
                                            "Invalid JSON claim 'path' segment at index $i in credential query '$id'"
                                        }
                                    }
                                    else -> throw IllegalArgumentException(
                                        "Invalid JSON claim 'path' segment type at index $i in credential query '$id'"
                                    )
                                }
                            }
                            JsonRequestedClaim(
                                id = claimId,
                                vctValues = vctValues!!,
                                claimPath = path,
                                values = values
                            )
                        }
                        dcqlClaims.add(requestedClaim)
                        if (claimId != null) {
                            dcqlClaimIdToClaim[claimId] = requestedClaim
                        }
                    }
                }

                val claimSetsElem = c["claim_sets"]
                if (claimSetsElem != null) {
                    require(dcqlClaims.isNotEmpty()) {
                        "'claim_sets' must not be present when 'claims' is absent or empty in credential query '$id'"
                    }
                    val claimSets = claimSetsElem as? JsonArray
                        ?: throw IllegalArgumentException("'claim_sets' must be a JSON array in credential query '$id'")
                    require(claimSets.isNotEmpty()) { "'claim_sets' must not be empty in credential query '$id'" }
                    require(dcqlClaimIdToClaim.size == dcqlClaims.size) {
                        "All claims must have an 'id' when 'claim_sets' is present in credential query '$id'"
                    }
                    for (claimSet in claimSets) {
                        val cs = claimSet as? JsonArray
                            ?: throw IllegalArgumentException(
                                "Each entry in 'claim_sets' must be a JSON array in credential query '$id'"
                            )
                        require(cs.isNotEmpty()) {
                            "Each claim_set in 'claim_sets' must not be empty in credential query '$id'"
                        }
                        val claimIdentifiers = cs.map { elem ->
                            val idStr = requireNonEmptyStringElement(
                                elem,
                                "claim_sets",
                                "credential query '$id'",
                            )
                            require(dcqlClaimIdToClaim.containsKey(idStr)) {
                                "Unknown claim id '$idStr' in 'claim_sets' for credential query '$id'"
                            }
                            idStr
                        }
                        dcqlClaimSets.add(
                            DcqlClaimSet(
                                claimIdentifiers = claimIdentifiers
                            )
                        )
                    }
                }

                val trustedAuthoritiesElem = c["trusted_authorities"]
                val issuerIdentifiers = mutableListOf<ByteString>()
                var hasTrustedAuthorities = false
                var rawTrustedAuthorities: JsonArray? = null
                if (trustedAuthoritiesElem != null) {
                    val trustedAuthorities = trustedAuthoritiesElem as? JsonArray
                        ?: throw IllegalArgumentException(
                            "'trusted_authorities' must be a JSON array in credential query '$id'"
                        )
                    require(trustedAuthorities.isNotEmpty()) {
                        "'trusted_authorities' must not be empty in credential query '$id'"
                    }
                    hasTrustedAuthorities = true
                    rawTrustedAuthorities = trustedAuthorities
                    for (taElem in trustedAuthorities) {
                        val ta = taElem as? JsonObject
                            ?: throw IllegalArgumentException(
                                "Each entry in 'trusted_authorities' must be a JSON object in credential query '$id'"
                            )
                        val type = requireNonEmptyString(
                            ta,
                            "type",
                            "trusted_authorities in credential query '$id'",
                        )
                        val taValues = ta["values"] as? JsonArray
                            ?: throw IllegalArgumentException(
                                "Missing or non-array 'values' in trusted_authorities for credential query '$id'"
                            )
                        require(taValues.isNotEmpty()) {
                            "'values' in trusted_authorities must not be empty for credential query '$id'"
                        }
                        for (v in taValues) {
                            val valueStr = requireNonEmptyStringElement(
                                v,
                                "trusted_authorities.values",
                                "credential query '$id'",
                            )
                            if (type == "aki") {
                                val decoded = try {
                                    valueStr.fromBase64Url()
                                } catch (e: IllegalArgumentException) {
                                    throw IllegalArgumentException(
                                        "Invalid base64url AKI '$valueStr' in trusted_authorities for query '$id'",
                                        e,
                                    )
                                }
                                require(decoded.isNotEmpty()) {
                                    "Empty AKI in trusted_authorities for query '$id'"
                                }
                                issuerIdentifiers.add(decoded)
                            }
                        }
                    }
                }

                val multiple = optionalBoolean(c, "multiple", "credential query '$id'") ?: false
                val keyBindingRequired = optionalBoolean(
                    c,
                    "require_cryptographic_holder_binding",
                    "credential query '$id'",
                ) ?: true
                dcqlCredentialQueries.add(
                    DcqlCredentialQuery(
                        id = id,
                        format = format,
                        meta = meta,
                        multiple = multiple,
                        mdocDocType = mdocDocType,
                        vctValues = vctValues,
                        issuerIdentifiers = issuerIdentifiers,
                        hasTrustedAuthorities = hasTrustedAuthorities,
                        rawTrustedAuthorities = rawTrustedAuthorities,
                        claims = dcqlClaims,
                        claimSets = dcqlClaimSets,
                        claimIdToClaim = dcqlClaimIdToClaim,
                        keyBindingRequired = keyBindingRequired,
                    )
                )
            }

            dcql["credential_sets"]?.let { credSetsElem ->
                val credentialSets = credSetsElem as? JsonArray
                    ?: throw IllegalArgumentException("'credential_sets' must be a JSON array")
                require(credentialSets.isNotEmpty()) {
                    "'credential_sets' must not be empty"
                }
                for (credentialSet in credentialSets) {
                    val s = credentialSet as? JsonObject
                        ?: throw IllegalArgumentException("Each entry in 'credential_sets' must be a JSON object")
                    val required = optionalBoolean(s, "required", "credential_set") ?: true

                    val credentialSetOptions = mutableListOf<DcqlCredentialSetOption>()
                    val options = s["options"] as? JsonArray
                        ?: throw IllegalArgumentException("Missing or non-array 'options' in credential_set")
                    require(options.isNotEmpty()) {
                        "'options' in credential_set must not be empty"
                    }
                    for (option in options) {
                        val optArr = option as? JsonArray
                            ?: throw IllegalArgumentException("Each option in 'options' must be a JSON array")
                        require(optArr.isNotEmpty()) {
                            "Each option in 'options' must not be empty"
                        }
                        val credIds = optArr.map { elem ->
                            val cid = requireNonEmptyStringElement(elem, "options", "credential_set")
                            require(cid in seenCredentialIds) {
                                "Unknown credential id '$cid' in credential_set options"
                            }
                            cid
                        }
                        credentialSetOptions.add(
                            DcqlCredentialSetOption(
                                credentialIds = credIds
                            )
                        )
                    }

                    dcqlCredentialSetQueries.add(
                        DcqlCredentialSetQuery(
                            required = required,
                            options = credentialSetOptions
                        )
                    )
                }
            }

            return DcqlQuery(
                credentialQueries = dcqlCredentialQueries,
                credentialSetQueries = dcqlCredentialSetQueries
            )
        }
    }
}

private fun DcqlCredentialQuery.toJson(): JsonObject = buildJsonObject {
    put("id", id)
    put("format", format)
    put("meta", meta)
    if (multiple) {
        put("multiple", true)
    }
    if (!keyBindingRequired) {
        put("require_cryptographic_holder_binding", false)
    }
    if (rawTrustedAuthorities != null) {
        put("trusted_authorities", rawTrustedAuthorities)
    } else if (issuerIdentifiers.isNotEmpty()) {
        putJsonArray("trusted_authorities") {
            addJsonObject {
                put("type", "aki")
                putJsonArray("values") {
                    issuerIdentifiers.forEach {
                        add(it.toBase64Url())
                    }
                }
            }
        }
    }
    if (claims.isNotEmpty()) {
        putJsonArray("claims") {
            claims.forEach { claim ->
                add(claim.toJson())
            }
        }
    }
    if (claimSets.isNotEmpty()) {
        putJsonArray("claim_sets") {
            claimSets.forEach { set ->
                addJsonArray {
                    set.claimIdentifiers.forEach { add(it) }
                }
            }
        }
    }
}

private fun DcqlCredentialSetQuery.toJson(): JsonObject = buildJsonObject {
    put("required", required)
    putJsonArray("options") {
        options.forEach { option ->
            addJsonArray {
                option.credentialIds.forEach { add(it) }
            }
        }
    }
}

private fun RequestedClaim.toJson(): JsonObject = buildJsonObject {
    if (id != null) {
        put("id", id)
    }
    putJsonArray("path") {
        when (this@toJson) {
            is MdocRequestedClaim -> {
                add(namespaceName)
                add(dataElementName)
            }
            is JsonRequestedClaim -> {
                claimPath.forEach { add(it) }
            }
        }
    }
    if (values != null && values!!.isNotEmpty()) {
        put("values", values!!)
    }
    if (this@toJson is MdocRequestedClaim) {
        put("intent_to_retain", intentToRetain)
    }
}