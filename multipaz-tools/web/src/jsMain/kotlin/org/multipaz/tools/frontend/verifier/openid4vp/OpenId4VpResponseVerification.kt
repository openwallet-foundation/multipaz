@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.presentment.TransactionData
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.tools.frontend.verifier.defaultVerifierZkSystemRepository
import org.multipaz.tools.frontend.verifier.validateJsonNestingDepth
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toHex
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.VerifiedPresentation
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Overall verification outcome for an OpenID4VP presentation response.
 */
enum class OpenId4VpVerificationStatus {
    VERIFIED,
    WARNING,
    WALLET_ERROR,
    FAILED,
}

/**
 * Transaction data verification status for a single transaction entry attached to a credential.
 */
data class OpenId4VpTransactionResult(
    val displayName: String,
    val verified: Boolean,
    val summary: String,
)

/**
 * Verified single credential presentation paired with issuer trust evaluation and raw encoding.
 */
data class OpenId4VpVerifiedCredentialResult(
    val credentialQueryId: String,
    val format: String,
    val presentation: VerifiedPresentation,
    val trustResult: TrustResult?,
    val rawEncodedPresentation: String,
    val claimsVerified: Boolean,
    val keyBound: Boolean,
    val zkpUsed: Boolean,
    val zkSystemSpecId: String? = null,
    val transactionResults: List<OpenId4VpTransactionResult> = emptyList(),
)

/**
 * Negotiation telemetry captured when delivering a Request Object via `request_uri POST`.
 */
data class OpenId4VpNegotiationTrace(
    val requestPassingMode: String,
    val walletNonce: String? = null,
    val walletMetadataRaw: String? = null,
    val walletMetadataPretty: String? = null,
    val events: List<String> = emptyList(),
)

/**
 * Full verification report produced for either W3C Digital Credentials API or URI Scheme
 * (`direct_post` / `direct_post.jwt`) OpenID4VP responses.
 */
data class OpenId4VpVerificationResult(
    val status: OpenId4VpVerificationStatus,
    val protocolLabel: String,
    val responseModeWire: String,
    val wasEncrypted: Boolean,
    val jweDecrypted: Boolean = false,
    val encryptionSummary: String?,
    val apvVerified: Boolean?,
    val stateVerified: Boolean?,
    val walletError: String? = null,
    val walletErrorDescription: String? = null,
    val rawResponseText: String,
    val decryptedPayloadText: String? = null,
    val sessionTranscriptHex: String? = null,
    val negotiationTrace: OpenId4VpNegotiationTrace? = null,
    val verifiedPresentations: List<OpenId4VpVerifiedCredentialResult> = emptyList(),
    val errorMessage: String? = null,
    val checkedAt: Instant,
    val durationMs: Long,
)

private val prettyJson = Json { prettyPrint = true }
private const val MAX_JWE_PROTECTED_HEADER_JSON_CHARS = 64 * 1024

/**
 * Safely captures URI Scheme `request_uri POST` negotiation metadata and pretty-prints
 * `wallet_metadata` under strict length and JSON nesting bounds.
 */
internal fun buildOpenId4VpNegotiationTrace(
    requestPassingMode: String,
    walletNonce: String?,
    walletMetadataRaw: String?,
    events: List<String>,
): OpenId4VpNegotiationTrace {
    val boundedRaw = walletMetadataRaw?.takeIf { it.isNotEmpty() }?.let { raw ->
        if (raw.length > MAX_JWE_PROTECTED_HEADER_JSON_CHARS) {
            raw.take(MAX_JWE_PROTECTED_HEADER_JSON_CHARS) +
                "\n... [truncated ${raw.length - MAX_JWE_PROTECTED_HEADER_JSON_CHARS} chars]"
        } else {
            raw
        }
    }
    val prettyMeta = walletMetadataRaw?.trim()
        ?.takeIf { it.isNotEmpty() && it.length <= MAX_JWE_PROTECTED_HEADER_JSON_CHARS }
        ?.let { trimmed ->
            try {
                validateJsonNestingDepth(trimmed, MAX_OPENID4VP_JSON_NESTING_DEPTH)
                val elem = Json.parseToJsonElement(trimmed)
                if (elem is JsonObject) {
                    prettyJson.encodeToString(JsonObject.serializer(), elem)
                } else {
                    null
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Exception) {
                null
            }
        }
    return OpenId4VpNegotiationTrace(
        requestPassingMode = requestPassingMode,
        walletNonce = walletNonce,
        walletMetadataRaw = boundedRaw,
        walletMetadataPretty = prettyMeta,
        events = events.takeLast(50),
    )
}

/**
 * Verifies a W3C Digital Credentials API OpenID4VP response object (`{ "response": ... }` or
 * `{ "vp_token": ..., "error": ... }`) using one or more configured [responseEncryptionKeys].
 */
suspend fun verifyOpenId4VpDcApiResponse(
    protocol: String,
    responseData: JsonObject,
    authorizationRequest: AuthorizationRequest,
    origin: String,
    responseEncryptionKeys: List<OpenId4VpSessionEncryptionKey>,
    requireApv: Boolean,
    trustManager: TrustManagerInterface,
    documentTypeRepository: DocumentTypeRepository,
    zkSystemRepository: ZkSystemRepository = defaultVerifierZkSystemRepository(),
    atTime: Instant = Clock.System.now(),
): OpenId4VpVerificationResult {
    val startMs = Clock.System.now().toEpochMilliseconds()
    val rawText = prettyJson.encodeToString(JsonObject.serializer(), responseData)
    val encryptedJwe = (responseData["response"] as? JsonPrimitive)?.takeIf { it.isString }?.content
    val responseWasEncrypted = authorizationRequest.responseMode.isEncrypted && responseData.containsKey("response")
    val encSummary = if (responseWasEncrypted) {
        extractJweSummary(encryptedJwe)
    } else {
        null
    }
    var decryptedOk = false
    var decryptedJsonText: String? = null
    var matchedAlg: Algorithm? = null

    return try {
        require(protocol == authorizationRequest.dcApiProtocol) {
            "DC API response protocol '$protocol' does not match request protocol '${authorizationRequest.dcApiProtocol}'"
        }
        val (parsed, matchedEncPubKey, resolvedAlg) = decryptResponseWithCandidates(
            responseWasEncrypted = responseWasEncrypted,
            encryptedResponse = encryptedJwe,
            authorizationRequest = authorizationRequest,
            responseEncryptionKeys = responseEncryptionKeys,
        ) { selectedKey, selectedAlg ->
            AuthorizationResponse.fromDcApiData(
                data = responseData,
                authorizationRequest = authorizationRequest,
                responseEncryptionKey = selectedKey,
                requireApv = requireApv,
                origin = origin,
                expectedAlg = selectedAlg,
            )
        }
        matchedAlg = resolvedAlg
        if (responseWasEncrypted) {
            decryptedOk = true
            decryptedJsonText = prettyJson.encodeToString(JsonObject.serializer(), parsed.toJson())
        }
        val isHpkeResponse = matchedAlg?.isJoseHpke == true
        finalizeVerification(
            parsed = parsed,
            protocolLabel = "W3C Digital Credentials API ($protocol)",
            authorizationRequest = authorizationRequest,
            origin = origin,
            responseEncryptionPublicKey = matchedEncPubKey,
            responseEncryptionAlg = matchedAlg,
            wasEncrypted = responseWasEncrypted,
            jweDecrypted = decryptedOk,
            encryptionSummary = encSummary,
            apvVerified = if (responseWasEncrypted && requireApv && !isHpkeResponse) true else null,
            stateVerified = null,
            rawResponseText = rawText,
            decryptedPayloadText = decryptedJsonText,
            negotiationTrace = null,
            trustManager = trustManager,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            atTime = atTime,
            startMs = startMs,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Exception) {
        val isHpkeResponse = matchedAlg?.isJoseHpke ?: isHpkeCompactJwe(encryptedJwe)
        buildFailureResult(
            protocolLabel = "W3C Digital Credentials API ($protocol)",
            authorizationRequest = authorizationRequest,
            wasEncrypted = responseWasEncrypted,
            jweDecrypted = decryptedOk,
            encryptionSummary = encSummary,
            apvVerified = if (responseWasEncrypted && requireApv && !isHpkeResponse) decryptedOk else null,
            stateVerified = null,
            rawResponseText = rawText,
            decryptedPayloadText = decryptedJsonText,
            negotiationTrace = null,
            errorMessage = e.message ?: e.toString(),
            atTime = atTime,
            startMs = startMs,
        )
    }
}

/**
 * Convenience single-key overload for [verifyOpenId4VpDcApiResponse].
 */
suspend fun verifyOpenId4VpDcApiResponse(
    protocol: String,
    responseData: JsonObject,
    authorizationRequest: AuthorizationRequest,
    origin: String,
    responseEncryptionKey: PrivateKey?,
    requireApv: Boolean,
    trustManager: TrustManagerInterface,
    documentTypeRepository: DocumentTypeRepository,
    zkSystemRepository: ZkSystemRepository = defaultVerifierZkSystemRepository(),
    atTime: Instant = Clock.System.now(),
    responseEncryptionAlg: Algorithm = Algorithm.ECDH_ES,
): OpenId4VpVerificationResult = verifyOpenId4VpDcApiResponse(
    protocol = protocol,
    responseData = responseData,
    authorizationRequest = authorizationRequest,
    origin = origin,
    responseEncryptionKeys = listOfNotNull(
        responseEncryptionKey?.let { OpenId4VpSessionEncryptionKey("single", null, it, responseEncryptionAlg) }
    ),
    requireApv = requireApv,
    trustManager = trustManager,
    documentTypeRepository = documentTypeRepository,
    zkSystemRepository = zkSystemRepository,
    atTime = atTime,
)

/**
 * Verifies an OpenID4VP URI Scheme `direct_post` / `direct_post.jwt` form parameter submission
 * using one or more configured [responseEncryptionKeys].
 */
suspend fun verifyOpenId4VpDirectPostResponse(
    params: Map<String, String>,
    authorizationRequest: AuthorizationRequest,
    responseEncryptionKeys: List<OpenId4VpSessionEncryptionKey>,
    requireApv: Boolean,
    trustManager: TrustManagerInterface,
    documentTypeRepository: DocumentTypeRepository,
    zkSystemRepository: ZkSystemRepository = defaultVerifierZkSystemRepository(),
    atTime: Instant = Clock.System.now(),
    negotiationTrace: OpenId4VpNegotiationTrace? = null,
): OpenId4VpVerificationResult {
    val startMs = Clock.System.now().toEpochMilliseconds()
    val rawObj = buildJsonObject {
        params.forEach { (k, v) -> put(k, v) }
    }
    val rawText = prettyJson.encodeToString(JsonObject.serializer(), rawObj)
    val encryptedJwe = params["response"]
    val responseWasEncrypted = authorizationRequest.responseMode.isEncrypted && params.containsKey("response")
    val encSummary = if (responseWasEncrypted) extractJweSummary(encryptedJwe) else null
    val protoLabel = "URI Scheme (${authorizationRequest.responseMode.wireValue})"
    var decryptedOk = false
    var decryptedJsonText: String? = null
    var computedStateVerified: Boolean? = null
    var matchedAlg: Algorithm? = null

    return try {
        require(authorizationRequest.responseMode.isDirectPost) {
            "verifyOpenId4VpDirectPostResponse requires direct_post or direct_post.jwt request, " +
                "was '${authorizationRequest.responseMode.wireValue}'"
        }
        val (parsed, matchedEncPubKey, resolvedAlg) = decryptResponseWithCandidates(
            responseWasEncrypted = responseWasEncrypted,
            encryptedResponse = encryptedJwe,
            authorizationRequest = authorizationRequest,
            responseEncryptionKeys = responseEncryptionKeys,
        ) { selectedKey, selectedAlg ->
            require((selectedKey != null) == authorizationRequest.responseMode.isEncrypted) {
                if (authorizationRequest.responseMode.isEncrypted) {
                    "responseEncryptionKey is required for response_mode '${authorizationRequest.responseMode.wireValue}'"
                } else {
                    "responseEncryptionKey must be null for unencrypted response_mode '${authorizationRequest.responseMode.wireValue}'"
                }
            }
            AuthorizationResponse.fromDirectPostParams(
                params = params,
                responseEncryptionKey = selectedKey,
                expectedNonce = authorizationRequest.nonce,
                clientMetadata = authorizationRequest.clientMetadata,
                expectedState = null,
                rejectUnexpectedState = false,
                requireApv = requireApv,
                expectedClientId = authorizationRequest.clientId,
                expectedResponseUri = authorizationRequest.responseUri,
                expectedAlg = selectedAlg,
            )
        }
        matchedAlg = resolvedAlg
        if (responseWasEncrypted) {
            decryptedOk = true
            decryptedJsonText = prettyJson.encodeToString(JsonObject.serializer(), parsed.toJson())
        }
        val expectedState = authorizationRequest.state
        val actualState = when (parsed) {
            is AuthorizationResponse.Success -> parsed.state
            is AuthorizationResponse.Error -> parsed.state
        }
        computedStateVerified = when {
            expectedState != null -> actualState == expectedState
            actualState != null -> false
            else -> null
        }
        if (computedStateVerified == false) {
            if (expectedState != null) {
                throw IllegalStateException("Response state mismatch: expected '$expectedState', got '$actualState'")
            } else {
                throw IllegalStateException("Unexpected 'state' parameter '$actualState' in response when request omitted 'state'")
            }
        }

        val isHpkeResponse = matchedAlg?.isJoseHpke == true
        finalizeVerification(
            parsed = parsed,
            protocolLabel = protoLabel,
            authorizationRequest = authorizationRequest,
            origin = null,
            responseEncryptionPublicKey = matchedEncPubKey,
            responseEncryptionAlg = matchedAlg,
            wasEncrypted = responseWasEncrypted,
            jweDecrypted = decryptedOk,
            encryptionSummary = encSummary,
            apvVerified = if (responseWasEncrypted && requireApv && !isHpkeResponse) true else null,
            stateVerified = computedStateVerified,
            rawResponseText = rawText,
            decryptedPayloadText = decryptedJsonText,
            negotiationTrace = negotiationTrace,
            trustManager = trustManager,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            atTime = atTime,
            startMs = startMs,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Exception) {
        val isHpkeResponse = matchedAlg?.isJoseHpke ?: isHpkeCompactJwe(encryptedJwe)
        buildFailureResult(
            protocolLabel = protoLabel,
            authorizationRequest = authorizationRequest,
            wasEncrypted = responseWasEncrypted,
            jweDecrypted = decryptedOk,
            encryptionSummary = encSummary,
            apvVerified = if (responseWasEncrypted && requireApv && !isHpkeResponse) decryptedOk else null,
            stateVerified = computedStateVerified ?: if (authorizationRequest.state != null) false else null,
            rawResponseText = rawText,
            decryptedPayloadText = decryptedJsonText,
            negotiationTrace = negotiationTrace,
            errorMessage = e.message ?: e.toString(),
            atTime = atTime,
            startMs = startMs,
        )
    }
}

/**
 * Convenience single-key overload for [verifyOpenId4VpDirectPostResponse].
 */
suspend fun verifyOpenId4VpDirectPostResponse(
    params: Map<String, String>,
    authorizationRequest: AuthorizationRequest,
    responseEncryptionKey: PrivateKey?,
    requireApv: Boolean,
    trustManager: TrustManagerInterface,
    documentTypeRepository: DocumentTypeRepository,
    zkSystemRepository: ZkSystemRepository = defaultVerifierZkSystemRepository(),
    atTime: Instant = Clock.System.now(),
    negotiationTrace: OpenId4VpNegotiationTrace? = null,
    responseEncryptionAlg: Algorithm = Algorithm.ECDH_ES,
): OpenId4VpVerificationResult = verifyOpenId4VpDirectPostResponse(
    params = params,
    authorizationRequest = authorizationRequest,
    responseEncryptionKeys = listOfNotNull(
        responseEncryptionKey?.let { OpenId4VpSessionEncryptionKey("single", null, it, responseEncryptionAlg) }
    ),
    requireApv = requireApv,
    trustManager = trustManager,
    documentTypeRepository = documentTypeRepository,
    zkSystemRepository = zkSystemRepository,
    atTime = atTime,
    negotiationTrace = negotiationTrace,
)

private fun encryptionAsymmetricKey(privateKey: PrivateKey): AsymmetricKey = when (privateKey) {
    is EcPrivateKey -> AsymmetricKey.anonymous(
        privateKey = privateKey,
        algorithm = privateKey.curve.defaultKeyAgreementAlgorithm,
    )
    is MlKemPrivateKey -> AsymmetricKey.anonymous(
        privateKey = privateKey,
        algorithm = privateKey.algorithm,
    )
    is HybridKemPrivateKey -> AsymmetricKey.anonymous(
        privateKey = privateKey,
        algorithm = privateKey.algorithm,
    )
    else -> throw IllegalArgumentException(
        "Unsupported OpenID4VP response encryption private key type: ${privateKey::class.simpleName}"
    )
}

private data class DecryptionCandidateMeta(
    val key: OpenId4VpSessionEncryptionKey,
    val advertisedKid: String?,
    val effectiveAlg: Algorithm,
)

private suspend fun selectDecryptionCandidatesForJwe(
    jweCompact: String,
    authorizationRequest: AuthorizationRequest,
    candidates: List<OpenId4VpSessionEncryptionKey>,
): List<DecryptionCandidateMeta> {
    val parts = jweCompact.split('.')
    require(parts.size == 5) {
        "Invalid compact JWE: expected 5 parts, got ${parts.size}"
    }
    val headerJson = parts[0].fromBase64Url().decodeToString()
    require(headerJson.length <= MAX_JWE_PROTECTED_HEADER_JSON_CHARS) {
        "JWE protected header exceeds $MAX_JWE_PROTECTED_HEADER_JSON_CHARS characters"
    }
    validateJsonNestingDepth(headerJson, MAX_OPENID4VP_JSON_NESTING_DEPTH)
    val headerObj = Json.parseToJsonElement(headerJson) as? JsonObject
        ?: throw IllegalArgumentException("JWE protected header must be a JSON object")

    val headerAlg = (headerObj["alg"] as? JsonPrimitive)
        ?.takeIf { it.isString && it.content.isNotBlank() }
        ?.content
        ?.let { runCatching { Algorithm.fromJoseAlgorithmIdentifier(it) }.getOrNull() }
    val headerKid = headerObj["kid"]?.let { kidElem ->
        val prim = kidElem as? JsonPrimitive
        require(prim != null && prim.isString && prim.content.isNotBlank()) {
            "JWE protected header 'kid' must be a non-blank string"
        }
        prim.content
    }
    val epkCrv = (headerObj["epk"] as? JsonObject)?.get("crv")?.let { crvElem ->
        (crvElem as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }?.content
    }

    val hasJwks = authorizationRequest.clientMetadata?.jwks?.isNotEmpty() == true
    val candidatesWithMeta = candidates.mapNotNull { cand ->
        val advertised = if (hasJwks) {
            runCatching {
                authorizationRequest.clientMetadata?.findEncryptionKey(cand.privateKey.publicKey, cand.alg)
            }.getOrNull() ?: return@mapNotNull null
        } else {
            null
        }
        DecryptionCandidateMeta(
            key = cand,
            advertisedKid = advertised?.kid ?: cand.kid?.trim()?.takeIf { it.isNotEmpty() },
            effectiveAlg = advertised?.algorithm ?: cand.alg,
        )
    }

    return if (headerKid != null) {
        val byKid = candidatesWithMeta.filter { it.advertisedKid == headerKid }
        if (byKid.isEmpty()) {
            throw IllegalArgumentException(
                "Encrypted response references JWE kid '$headerKid' which does not match any session encryption key"
            )
        }
        val narrowedByAlg = if (byKid.size > 1 && headerAlg != null) {
            byKid.filter { it.effectiveAlg == headerAlg }.ifEmpty { byKid }
        } else {
            byKid
        }
        if (narrowedByAlg.size > 1 && epkCrv != null) {
            narrowedByAlg.filter { (it.key.privateKey as? EcPrivateKey)?.curve?.jwkName == epkCrv }
                .ifEmpty { narrowedByAlg }
        } else {
            narrowedByAlg
        }
    } else {
        val keyless = candidatesWithMeta.filter { it.advertisedKid == null }
        val byAlg = if (headerAlg != null) {
            keyless.filter { it.effectiveAlg == headerAlg }
        } else {
            keyless
        }
        val matched = if (epkCrv != null && (headerAlg == null || headerAlg == Algorithm.ECDH_ES)) {
            byAlg.filter { (it.key.privateKey as? EcPrivateKey)?.curve?.jwkName == epkCrv }
        } else {
            byAlg
        }
        if (matched.isEmpty()) {
            throw IllegalArgumentException(
                "Encrypted response omitted JWE 'kid' header and did not match any keyless session encryption key"
            )
        }
        matched
    }
}

private suspend fun <T> decryptResponseWithCandidates(
    responseWasEncrypted: Boolean,
    encryptedResponse: String?,
    authorizationRequest: AuthorizationRequest,
    responseEncryptionKeys: List<OpenId4VpSessionEncryptionKey>,
    parseWithKey: suspend (AsymmetricKey?, Algorithm?) -> T,
): Triple<T, PublicKey?, Algorithm?> {
    if (!responseWasEncrypted) {
        val fallback = responseEncryptionKeys.firstOrNull()
        val fallbackKey = fallback?.privateKey?.let { encryptionAsymmetricKey(it) }
        return Triple(parseWithKey(fallbackKey, fallback?.alg), null, null)
    }
    val jweStr = encryptedResponse
        ?: throw IllegalArgumentException("Missing encrypted 'response' parameter")
    val candidates = selectDecryptionCandidatesForJwe(
        jweCompact = jweStr,
        authorizationRequest = authorizationRequest,
        candidates = responseEncryptionKeys,
    )
    if (candidates.size == 1) {
        val cand = candidates.single()
        val parsed = parseWithKey(encryptionAsymmetricKey(cand.key.privateKey), cand.effectiveAlg)
        return Triple(parsed, cand.key.privateKey.publicKey, cand.effectiveAlg)
    }
    var lastDecryptFailure: IllegalStateException? = null
    for (cand in candidates) {
        try {
            val parsed = parseWithKey(encryptionAsymmetricKey(cand.key.privateKey), cand.effectiveAlg)
            return Triple(parsed, cand.key.privateKey.publicKey, cand.effectiveAlg)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: InvalidRequestException) {
            throw e
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: IllegalStateException) {
            lastDecryptFailure = e
        }
    }
    throw (lastDecryptFailure ?: IllegalStateException("Encrypted response did not match any session encryption key"))
}

private suspend fun finalizeVerification(
    parsed: AuthorizationResponse,
    protocolLabel: String,
    authorizationRequest: AuthorizationRequest,
    origin: String?,
    responseEncryptionPublicKey: PublicKey?,
    responseEncryptionAlg: Algorithm?,
    wasEncrypted: Boolean,
    jweDecrypted: Boolean,
    encryptionSummary: String?,
    apvVerified: Boolean?,
    stateVerified: Boolean?,
    rawResponseText: String,
    decryptedPayloadText: String?,
    negotiationTrace: OpenId4VpNegotiationTrace?,
    trustManager: TrustManagerInterface,
    documentTypeRepository: DocumentTypeRepository,
    zkSystemRepository: ZkSystemRepository,
    atTime: Instant,
    startMs: Long,
): OpenId4VpVerificationResult {
    if (authorizationRequest.responseMode.isDcApi) {
        authorizationRequest.validateOrigin(origin)
    }
    when (parsed) {
        is AuthorizationResponse.Error -> {
            val nowMs = Clock.System.now().toEpochMilliseconds()
            return OpenId4VpVerificationResult(
                status = OpenId4VpVerificationStatus.WALLET_ERROR,
                protocolLabel = protocolLabel,
                responseModeWire = authorizationRequest.responseMode.wireValue,
                wasEncrypted = wasEncrypted,
                jweDecrypted = jweDecrypted,
                encryptionSummary = encryptionSummary,
                apvVerified = apvVerified,
                stateVerified = stateVerified,
                walletError = parsed.error,
                walletErrorDescription = parsed.errorDescription,
                rawResponseText = rawResponseText,
                decryptedPayloadText = decryptedPayloadText,
                negotiationTrace = negotiationTrace,
                errorMessage = "Wallet returned error '${parsed.error}': ${parsed.errorDescription ?: "no description"}",
                checkedAt = atTime,
                durationMs = (nowMs - startMs).coerceAtLeast(0L),
            )
        }
        is AuthorizationResponse.Success -> {
            val queries = authorizationRequest.dcqlQuery.credentialQueries
            val queriesById = queries.associateBy { it.id }
            val hasMdoc = queries.any { it.format == "mso_mdoc" || it.format == "mso_mdoc_zk" }
            val hasZk = queries.any { it.format == "mso_mdoc_zk" }
            if (hasZk) {
                LongfellowZkSystem.initialize()
            }

            val sessionTranscript = if (hasMdoc) {
                authorizationRequest.computeSessionTranscript(
                    origin = if (authorizationRequest.responseMode.isDcApi) origin else null,
                    responseEncryptionKey = if (authorizationRequest.responseMode.isEncrypted) {
                        responseEncryptionPublicKey
                            ?: throw IllegalStateException("Missing matched response encryption public key for SessionTranscript")
                    } else {
                        null
                    },
                    responseEncryptionAlg = if (authorizationRequest.responseMode.isEncrypted) {
                        responseEncryptionAlg
                    } else {
                        null
                    },
                )
            } else {
                null
            }
            val transcriptHex = sessionTranscript?.let { Cbor.encode(it).toHex() }

            // Bind all DC API responses (unsigned, single-signed, and multisigned) strictly to the
            // validated caller origin ("origin:<origin>"), rather than accepting any origin from
            // a multi-origin expected_origins list or falling back to client_id.
            val explicitExpectedAudience = if (authorizationRequest.responseMode.isDcApi) {
                val verifiedOrigin = origin?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("Caller origin is required for DC API requests")
                "origin:$verifiedOrigin"
            } else {
                null
            }

            val verifiedList = parsed.vpToken.verify(
                authorizationRequest = authorizationRequest,
                sessionTranscript = sessionTranscript,
                atTime = atTime,
                documentTypeRepository = documentTypeRepository,
                zkSystemRepository = zkSystemRepository,
                expectedAudience = explicitExpectedAudience,
            )

            val occurrenceCounters = mutableMapOf<String, Int>()
            val credentialResults = verifiedList.map { vp ->
                val credId = vp.vpTokenIdentifier
                    ?: throw IllegalStateException("Verified presentation is missing vpTokenIdentifier")
                val occurrenceIndex = occurrenceCounters[credId] ?: 0
                occurrenceCounters[credId] = occurrenceIndex + 1
                val rawEncoded = parsed.vpToken.presentations[credId]?.getOrNull(occurrenceIndex) ?: ""
                val query = queriesById[credId]
                val presentedDocType = when (vp) {
                    is MdocVerifiedPresentation -> vp.docType
                    is JsonVerifiedPresentation -> vp.vct
                }
                val trustResult = vp.documentSignerCertChain?.let { chain ->
                    try {
                        trustManager.verify(
                            chain = chain.certificates,
                            atTime = atTime,
                            docType = presentedDocType,
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Error) {
                        throw e
                    } catch (e: Exception) {
                        TrustResult(isTrusted = false, error = e)
                    }
                }
                val txSummaries = evaluateTransactionResults(vp)

                OpenId4VpVerifiedCredentialResult(
                    credentialQueryId = credId,
                    format = query?.format ?: when (vp) {
                        is MdocVerifiedPresentation -> if (vp.zkpUsed) "mso_mdoc_zk" else "mso_mdoc"
                        is JsonVerifiedPresentation -> "dc+sd-jwt"
                    },
                    presentation = vp,
                    trustResult = trustResult,
                    rawEncodedPresentation = rawEncoded,
                    claimsVerified = txSummaries.all { it.verified },
                    keyBound = vp.keyBound,
                    zkpUsed = vp.zkpUsed,
                    zkSystemSpecId = (vp as? MdocVerifiedPresentation)?.zkSystemSpecId,
                    transactionResults = txSummaries,
                )
            }

            if (credentialResults.isEmpty()) {
                return buildFailureResult(
                    protocolLabel = protocolLabel,
                    authorizationRequest = authorizationRequest,
                    wasEncrypted = wasEncrypted,
                    jweDecrypted = jweDecrypted,
                    encryptionSummary = encryptionSummary,
                    apvVerified = apvVerified,
                    stateVerified = stateVerified,
                    rawResponseText = rawResponseText,
                    decryptedPayloadText = decryptedPayloadText,
                    negotiationTrace = negotiationTrace,
                    errorMessage = "Response vp_token contains no verified presentations",
                    atTime = atTime,
                    startMs = startMs,
                )
            }

            val failedTxMessages = credentialResults
                .flatMap { cred -> cred.transactionResults.filter { !it.verified } }
                .map { "${it.displayName}: ${it.summary}" }
            val allTrusted = credentialResults.isNotEmpty() && credentialResults.all { it.trustResult?.isTrusted == true }
            val anyTestOnly = credentialResults.any { r ->
                r.trustResult?.trustPoints?.any { it.metadata.testOnly } == true
            }
            val status = when {
                failedTxMessages.isNotEmpty() -> OpenId4VpVerificationStatus.FAILED
                allTrusted && !anyTestOnly -> OpenId4VpVerificationStatus.VERIFIED
                else -> OpenId4VpVerificationStatus.WARNING
            }
            val nowMs = Clock.System.now().toEpochMilliseconds()

            return OpenId4VpVerificationResult(
                status = status,
                protocolLabel = protocolLabel,
                responseModeWire = authorizationRequest.responseMode.wireValue,
                wasEncrypted = wasEncrypted,
                jweDecrypted = jweDecrypted,
                encryptionSummary = encryptionSummary,
                apvVerified = apvVerified,
                stateVerified = stateVerified,
                rawResponseText = rawResponseText,
                decryptedPayloadText = decryptedPayloadText,
                sessionTranscriptHex = transcriptHex,
                negotiationTrace = negotiationTrace,
                verifiedPresentations = credentialResults,
                errorMessage = failedTxMessages.takeIf { it.isNotEmpty() }?.joinToString("; "),
                checkedAt = atTime,
                durationMs = (nowMs - startMs).coerceAtLeast(0L),
            )
        }
    }
}

private suspend fun evaluateTransactionResults(vp: VerifiedPresentation): List<OpenId4VpTransactionResult> {
    if (vp.transactionData.isEmpty()) return emptyList()
    return vp.transactionData.map { tx ->
        try {
            when (vp) {
                is MdocVerifiedPresentation -> {
                    val elements = vp.transactionResponses?.get(tx.type.identifier)
                    if (elements == null) {
                        OpenId4VpTransactionResult(
                            displayName = tx.type.displayName,
                            verified = true,
                            summary = "✓ Transaction hash verified (mdoc DeviceSigned)",
                        )
                    } else {
                        OpenId4VpTransactionResult(
                            displayName = tx.type.displayName,
                            verified = true,
                            summary = verifyMdocTx(tx, elements),
                        )
                    }
                }
                is JsonVerifiedPresentation -> {
                    val claim = vp.transactionResponses?.get(tx.type.identifier)
                    if (claim == null) {
                        OpenId4VpTransactionResult(
                            displayName = tx.type.displayName,
                            verified = true,
                            summary = "✓ Transaction hash verified (KB-JWT)",
                        )
                    } else {
                        OpenId4VpTransactionResult(
                            displayName = tx.type.displayName,
                            verified = true,
                            summary = verifySdJwtTx(tx, claim),
                        )
                    }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Exception) {
            OpenId4VpTransactionResult(
                displayName = tx.type.displayName,
                verified = false,
                summary = "✗ Verification failed: ${e.message ?: e.toString()}",
            )
        }
    }
}

private suspend fun <T : Any> verifyMdocTx(
    tx: TransactionData<T>,
    elements: Map<String, DataItem>,
): String {
    tx.verifyMdocResponse(elements)
    return "✓ Verified"
}

private suspend fun <T : Any> verifySdJwtTx(
    tx: TransactionData<T>,
    claim: JsonElement,
): String {
    tx.verifySdJwtResponse(claim.jsonObject)
    return "✓ Verified"
}

private fun isHpkeCompactJwe(compactJwe: String?): Boolean {
    val clean = compactJwe?.trim() ?: return false
    val parts = clean.split('.')
    if (parts.size != 5) return false
    return try {
        val headerJson = parts[0].fromBase64Url().decodeToString()
        if (headerJson.length > MAX_JWE_PROTECTED_HEADER_JSON_CHARS) return false
        validateJsonNestingDepth(headerJson, MAX_OPENID4VP_JSON_NESTING_DEPTH)
        val obj = Json.parseToJsonElement(headerJson) as? JsonObject ?: return false
        val algStr = (obj["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return false
        Algorithm.fromJoseAlgorithmIdentifier(algStr).isJoseHpke
    } catch (_: Exception) {
        false
    }
}

private fun extractJweSummary(compactJwe: String?): String? {
    val clean = compactJwe?.trim() ?: return null
    val parts = clean.split('.')
    if (parts.size != 5) return null
    return try {
        val headerJson = parts[0].fromBase64Url().decodeToString()
        require(headerJson.length <= MAX_JWE_PROTECTED_HEADER_JSON_CHARS) {
            "JWE protected header exceeds $MAX_JWE_PROTECTED_HEADER_JSON_CHARS characters"
        }
        validateJsonNestingDepth(headerJson, MAX_OPENID4VP_JSON_NESTING_DEPTH)
        val obj = Json.parseToJsonElement(headerJson) as? JsonObject ?: return "JWE (5 parts)"
        val alg = (obj["alg"] as? JsonPrimitive)?.content ?: "?"
        val parsedAlg = runCatching { Algorithm.fromJoseAlgorithmIdentifier(alg) }.getOrNull()
        val enc = (obj["enc"] as? JsonPrimitive)?.content
        val crv = ((obj["epk"] as? JsonObject)?.get("crv") as? JsonPrimitive)?.content
        val kid = (obj["kid"] as? JsonPrimitive)?.content
        val hasApv = obj.containsKey("apv")
        val hasEk = obj.containsKey("ek")
        buildString {
            append("alg=").append(alg)
            when {
                enc != null -> append(", enc=").append(enc)
                parsedAlg?.isJoseHpkeIntegrated == true -> append(" (HPKE Integrated)")
                else -> append(", enc=?")
            }
            if (crv != null) append(", crv=").append(crv)
            if (hasEk) append(", ek present")
            if (kid != null) append(", kid=").append(kid)
            if (hasApv) append(", apv present")
        }
    } catch (_: Exception) {
        "JWE (5 parts)"
    }
}

private fun buildFailureResult(
    protocolLabel: String,
    authorizationRequest: AuthorizationRequest,
    wasEncrypted: Boolean,
    jweDecrypted: Boolean,
    encryptionSummary: String?,
    apvVerified: Boolean?,
    stateVerified: Boolean?,
    rawResponseText: String,
    decryptedPayloadText: String?,
    negotiationTrace: OpenId4VpNegotiationTrace?,
    errorMessage: String,
    atTime: Instant,
    startMs: Long,
): OpenId4VpVerificationResult {
    val nowMs = Clock.System.now().toEpochMilliseconds()
    return OpenId4VpVerificationResult(
        status = OpenId4VpVerificationStatus.FAILED,
        protocolLabel = protocolLabel,
        responseModeWire = authorizationRequest.responseMode.wireValue,
        wasEncrypted = wasEncrypted,
        jweDecrypted = jweDecrypted,
        encryptionSummary = encryptionSummary,
        apvVerified = apvVerified,
        stateVerified = stateVerified,
        rawResponseText = rawResponseText,
        decryptedPayloadText = decryptedPayloadText,
        negotiationTrace = negotiationTrace,
        errorMessage = errorMessage,
        checkedAt = atTime,
        durationMs = (nowMs - startMs).coerceAtLeast(0L),
    )
}
