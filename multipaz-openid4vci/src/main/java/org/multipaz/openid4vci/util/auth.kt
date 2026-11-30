package org.multipaz.openid4vci.util

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.ApplicationRequest
import io.ktor.server.request.httpMethod
import io.ktor.server.request.uri
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import kotlin.time.Clock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Uint
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.openid4vci.credential.CredentialFactoryRegistry
import org.multipaz.openid4vci.customization.NonceManager
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.util.Logger
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.rpc.handler.SimpleCipher
import org.multipaz.server.common.getBaseUrl
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.validateJwt
import org.multipaz.rpc.backend.Configuration

import org.multipaz.server.common.ServerException
import org.multipaz.server.common.baseUrl
import org.multipaz.server.enrollment.ServerIdentity
import org.multipaz.server.enrollment.validateServerIdentityCertificateChain
import kotlin.time.Duration
import kotlin.time.Instant

private const val TAG = "auth"

const val OAUTH_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
const val MULTIPAZ_PRE_AUTHORIZE_URI = "https://pre-authorize.multipaz.org/"
const val OPENID4VP_REQUEST_URI_PREFIX = "https://rp.example.com/oidc/request/"

val AUTHZ_REQ = ContentType("application", "oauth-authz-req+jwt")

/**
 * Types of opaque session ids for client-server communication.
 */
enum class OpaqueIdType {
    PAR_CODE,
    AUTHORIZATION_STATE,
    ISSUER_STATE,
    REDIRECT,
    ACCESS_TOKEN,
    REFRESH_TOKEN,
    PID_READING,
    AUTH_SESSION,  // for use in /authorize_challenge
    OPENID4VP_CODE,  // send to /authorize when we want openid4vp request
    OPENID4VP_STATE,  // for state field in openid4vp
    OPENID4VP_PRESENTATION,  // for use in presentation_during_issuance_session
    RECORDS_STATE,  // oauth state to authorize with System of Record
    PRE_AUTHORIZED,  // pre-authorized code
    ADMIN_COOKIE,  // administrative login cookie
}

/**
 * Creates an opaque session id ("code") that can be safely given to the client. On the server
 * the session is just identified by its id, which stays the same. When referencing the session
 * from the client, we do not want the client to be able to play any games, thus the actual
 * server-side id and a small amount of metadata is encrypted using server secret key.
 *
 * We use these codes for many purposes (identified by [OpaqueIdType]) and always validate
 * that the code we get is actually created for its intended purpose. Also a code contains
 * expiration time, a code can only be used until it expires.
 */
suspend fun idToCode(type: OpaqueIdType, id: String, expiresIn: Duration): String {
    val buf = ByteStringBuilder()
    buf.append(type.ordinal.toByte())
    val idBytes = id.toByteArray()
    check(idBytes.size <= 255)
    buf.append(idBytes.size.toByte())
    buf.append(idBytes)
    val expiration = Clock.System.now() + expiresIn
    buf.append(Cbor.encode(Uint(expiration.epochSeconds.toULong())))
    val cipher = BackendEnvironment.getInterface(SimpleCipher::class)!!
    return cipher.encrypt(buf.toByteString().toByteArray()).toBase64Url()
}

/**
 * Decodes opaque session id ("code") into server-side id, validating code purpose (type)
 * and expiration time.
 */
suspend fun codeToId(type: OpaqueIdType, code: String): String {
    val cipher = BackendEnvironment.getInterface(SimpleCipher::class)!!
    val buf = cipher.decrypt(code.fromBase64Url())
    if (buf[0].toInt() != type.ordinal) {
        throw IllegalArgumentException(
            "Not required code/token type, need ${type.ordinal}, got ${buf[0].toInt()}")
    }
    val len = buf[1].toInt()
    val offsetAndExpirationTimeEpochSeconds = Cbor.decode(buf, 2 + len)
    // returned offset should be at the end of the string
    if (offsetAndExpirationTimeEpochSeconds.first != buf.size) {
        throw IllegalArgumentException("Decoding error")
    }
    // expiration time should not be in the past
    if (offsetAndExpirationTimeEpochSeconds.second.asNumber < Clock.System.now().epochSeconds) {
        throw IllegalArgumentException("Code/token expired")
    }
    return String(buf, 2, len)
}

/**
 * DPoP Authorization validation.
 */
suspend fun authorizeWithDpop(
    request: ApplicationRequest,
    publicKey: PublicKey,
    clientId: String,
    accessToken: String?,
    isResourceServer: Boolean,
    initial: Boolean,
) {
    val auth = request.headers["Authorization"]
    if (accessToken == null) {
        if (auth != null) {
            throw InvalidRequestException("Unexpected authorization header")
        }
    } else {
        if (auth == null) {
            throw InvalidRequestException("Authorization header required")
        }
        if (auth.take(5).lowercase() != "dpop ") {
            throw InvalidRequestException("DPoP authorization required")
        }
        if (auth.substring(5) != accessToken) {
            throw InvalidRequestException("Stale or invalid access token")
        }
    }

    validateDPoPJwt(request, publicKey, clientId, accessToken, isResourceServer, initial)
}

suspend fun respondWithNewDPoPNonce(call: ApplicationCall, nonces: NonceManager.Nonces) {
    nonces.dpopNonce?.let { call.response.header("DPoP-Nonce", it) }
    nonces.clientAttestationNonce?.let {
        call.response.header("OAuth-Client-Attestation-Challenge", it)
    }
    call.response.header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
    call.respondText(status = HttpStatusCode.Unauthorized, text = buildJsonObject {
        put("error", "access_denied")
        put("error_description", "Use fresh DPoP nonce")
    }.toString())
}

/**
 * Ensures Oauth client attestation attached to the given HTTP request is valid.
 *
 * See https://drafts.oauth.net/draft-ietf-oauth-attestation-based-client-auth/draft-ietf-oauth-attestation-based-client-auth.html
 *
 * @throws InvalidRequestException request is syntactically incorrect
 * @throws IllegalArgumentException attestation or attestation proof-of-possession signature is not valid
 * @return attestation public key
 */
suspend fun validateClientAttestation(
    request: ApplicationRequest,
    clientId: String
): PublicKey? {
    val clientAttestationJwt = request.headers["OAuth-Client-Attestation"]
        ?: return null
    Logger.dJwt(TAG, "Received OAuth-Client-Attestation JWT", clientAttestationJwt)

    val configuration = BackendEnvironment.getInterface(Configuration::class)!!
    val requireIssuerMatch =
        configuration.getValue("require_client_attestation_iss_match") == "true"

    val attestationBody = try {
        validateJwt(
            jwt = clientAttestationJwt,
            jwtName = "Client Attestation",
            publicKey = null,
            maxValidity = Duration.INFINITE,
            checks = buildMap {
                put(WebTokenCheck.TRUST, "trusted_client_attestations")  // where to find CA
                put(WebTokenCheck.TYP, "oauth-client-attestation+jwt")
                put(WebTokenCheck.SUB, clientId)
                if (requireIssuerMatch) {
                    put(WebTokenCheck.X5C_CN_ISS_MATCH, "required")
                }
            },
            certificateChainValidator = { chain, instant ->
                validateServerIdentityCertificateChain(
                    ServerIdentity.WALLET_ATTESTATION, chain, instant)
            }
        )
    } catch (err: IllegalArgumentException) {
        if (err.cause is SignatureVerificationException) {
            throw ServerException("invalid_client_attestation", err.message ?: "", err.cause)
        }
        throw err
    }

    return PublicKey.fromJwk(attestationBody["cnf"]!!.jsonObject["jwk"]!!.jsonObject)
}
/**
 * Ensures Oauth client attestation proof-of-possession attached to the given HTTP request is
 * valid.
 */
suspend fun validateClientAttestationPoP(
    request: ApplicationRequest,
    clientId: String,
    attestationKey: PublicKey
) {
    val popJwt = request.headers["OAuth-Client-Attestation-PoP"]
        ?: throw InvalidRequestException("OAuth-Client-Attestation-PoP header required")
    Logger.dJwt(TAG, "Received OAuth-Client-Attestation-PoP JWT", popJwt)

    val configuration = BackendEnvironment.getInterface(Configuration::class)!!
    val baseUrl = configuration.baseUrl
    val useClientAttestationChallenge =
        configuration.getValue("use_client_attestation_challenge") != "false"

    try {
        validateJwt(
            jwt = popJwt,
            jwtName = "Client attestation PoP",
            publicKey = attestationKey,
            checks = buildMap {
                put(WebTokenCheck.IDENT, clientId)
                put(WebTokenCheck.TYP, "oauth-client-attestation-pop+jwt")
                put(WebTokenCheck.ISS, clientId)
                put(WebTokenCheck.AUD, baseUrl)
                if (useClientAttestationChallenge) {
                    put(WebTokenCheck.CHALLENGE, "challenge")
                }
            },
            nonceValidator = NonceManager.get()::checkAndConsumeClientAttestationNonce
        )
    } catch (err: IllegalArgumentException) {
        if (err.cause is SignatureVerificationException) {
            throw ServerException("invalid_client_attestation", err.message ?: "", err.cause)
        }
        throw err
    }
}

suspend fun respondWithNewClientAttestationChallenge(
    call: ApplicationCall,
    nonces: NonceManager.Nonces
) {
    nonces.dpopNonce?.let { call.response.header("DPoP-Nonce", it) }
    nonces.clientAttestationNonce?.let {
        call.response.header("OAuth-Client-Attestation-Challenge", it)
    }
    call.respondText(
        status = HttpStatusCode.BadRequest,
        text = "{\"error\": \"use_attestation_challenge\"}\n",
        contentType = ContentType.Application.Json
    )
}

/**
 * Creates issuance session based on the given HTTP request and returns a unique id for it.
 */
suspend fun createSession(
    request: ApplicationRequest,
    parameters: Parameters,
    expiration: Instant,
    requireAuthentication: Boolean = true
): String {
    // Read all parameters
    val clientId = parameters["client_id"]
        ?: throw InvalidRequestException("missing parameter 'client_id'")
    val (scope, configurationId) = getScopeAndCredentialId(parameters)
    if (parameters["response_type"] != "code") {
        throw InvalidRequestException("invalid parameter 'response_type'")
    }
    if (parameters["code_challenge_method"] != "S256") {
        throw InvalidRequestException("invalid parameter 'code_challenge_method'")
    }
    val redirectUri = parameters["redirect_uri"]
        ?: throw InvalidRequestException("missing parameter 'redirect_uri'")
    val clientState = parameters["state"]
    if (!redirectUri.matches(plausibleUrl)) {
        throw InvalidRequestException("invalid parameter value 'redirect_uri'")
    }
    val codeChallenge = try {
        ByteString(parameters["code_challenge"]!!.fromBase64Url())
    } catch (_: Exception) {
        throw InvalidRequestException("invalid parameter 'code_challenge'")
    }
    val attestationKey = validateClientAttestation(request, clientId)
    if (attestationKey != null) {
        // this will throw ChallengeInvalidException if no/expired/invalid challenge is given
        validateClientAttestationPoP(request, clientId, attestationKey)
    }
    val clientAuthenticated = attestationKey != null || validateClientAssertion(parameters, clientId)
    if (!clientAuthenticated && requireAuthentication) {
        throw InvalidRequestException("client is not authenticated")
    }

    // Validate DPoP if any
    val dpopKey = processInitialDPoP(request)
    if (dpopKey != null) {
        validateDPoPJwt(
            request = request,
            publicKey = dpopKey,
            clientId = clientId,
            accessToken = null,
            isResourceServer = false,
            initial = true
        )
    } else {
        // DPoP is not supplied. We are OK with that as long as clientId is authenticated
        // one way or the other.
        if (!clientAuthenticated) {
            throw InvalidRequestException("client is not authenticated and DPoP is missing")
        }
    }

    // Create a session
    return IssuanceState.createIssuanceState(
        IssuanceState(clientId, scope, attestationKey,
            dpopKey, redirectUri, codeChallenge, configurationId, clientState),
        expiration
    )
}

suspend fun getScopeAndCredentialId(parameters: Parameters): Pair<String, String?> {
    val authorizationDetails = parameters["authorization_details"]
    val configurationId = authorizationDetails?.let {
        val authDetails = Json.parseToJsonElementBounded(authorizationDetails).jsonArray
        if (authDetails.size != 1) {
            throw InvalidRequestException("only single-element 'authorization_details' is supported")
        }
        val auth = authDetails[0].jsonObject
        if (auth["type"]?.jsonPrimitive?.content != "openid_credential") {
            throw InvalidRequestException("only 'authorization_details' of openid_credential type is supported")
        }
        auth["credential_configuration_id"]!!.jsonPrimitive.content
    }
    val registry = BackendEnvironment.getInterface(CredentialFactoryRegistry::class)!!
    val scope = if (configurationId == null) {
        parameters["scope"]
            ?: throw InvalidRequestException("either 'scope' or 'authorization_details' must be given")
    } else {
        val factory = registry.byId[configurationId]
            ?: throw InvalidRequestException("invalid 'credential_configuration_id' in 'authorization_details'")
        factory.scope
    }
    val supportedScopes = registry.supportedScopes
    if (!supportedScopes.contains(scope)) {
        throw InvalidRequestException("invalid parameter 'scope'")
    }
    return Pair(scope, configurationId)
}

/**
 * Process the initial DPoP header (that establishes the key for the rest of the session).
 */
fun processInitialDPoP(request: ApplicationRequest): PublicKey? {
    val dpopJwt = request.headers["DPoP"] ?: return null
    val dpopParts = dpopJwt.split('.')
    if (dpopParts.size != 3) {
        throw InvalidRequestException("invalid DPoP JWT")
    }
    val dpopHeader = Json.parseToJsonElementBounded(
        dpopParts[0].fromBase64Url().decodeToString()
    ).jsonObject
    return PublicKey.fromJwk(
        jwk = (dpopHeader["jwk"] as? JsonObject)
            ?: throw InvalidRequestException("no jwk in DPoP header")
    )
}

/**
 * Validates Oauth client assertion.
 */
suspend fun validateClientAssertion(parameters: Parameters, clientId: String): Boolean {
    if (parameters["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") {
        return false
    }
    val clientAssertionJwt = parameters["client_assertion"] ?: return false
    Logger.dJwt(TAG, "Received Client Assertion JWT", clientAssertionJwt)
    validateClientAssertionJwt(clientAssertionJwt, clientId)
    return true
}

private suspend fun validateDPoPJwt(
    request: ApplicationRequest,
    publicKey: PublicKey,
    clientId: String,
    accessToken: String?,
    isResourceServer: Boolean,
    initial: Boolean,
) {
    val dpop = request.headers["DPoP"] ?: throw InvalidRequestException("DPoP header required")
    Logger.dJwt(TAG, "Received DPoP JWT", dpop)
    val baseUrl = BackendEnvironment.getBaseUrl()
    val nonceManager = NonceManager.get()
    val nonceValidator: suspend (String) -> Unit = if (isResourceServer) {
        nonceManager::checkAndConsumeResourceDPoPNonce
    } else {
        nonceManager::checkAndConsumeAuthorizationDPoPNonce
    }
    val body = try {
        validateJwt(
            jwt = dpop,
            jwtName = "DPoP JWT",
            publicKey = publicKey,
            checks = buildMap {
                put(WebTokenCheck.TYP, "dpop+jwt")
                put(WebTokenCheck.IDENT, clientId)
                put(WebTokenCheck.HTM, request.httpMethod.value)
                // NB: cannot use req.requestURL, as it does not take into account potential frontends.
                put(WebTokenCheck.HTU, "$baseUrl${request.uri}")
                if (!initial) {
                    put(WebTokenCheck.CHALLENGE, "nonce")
                }
                if (accessToken != null) {
                    val athHash = Crypto.digest(Algorithm.SHA256, accessToken.encodeToByteArray())
                    put(WebTokenCheck.ATH, athHash.toBase64Url())
                }
            },
            nonceValidator = nonceValidator
        )
    } catch (err: IllegalArgumentException) {
        if (err.cause is SignatureVerificationException) {
            throw InvalidRequestException(err.message)
        }
        throw err
    }
    if (accessToken == null && body.containsKey("ath")) {
        throw InvalidRequestException("DPoP JWT: 'ath' specified, but not expected")
    }
}

/**
 * Extract access token for a DPoP-protected requests.
 *
 * DPoP headers must be already validated by this point.
 */
fun extractAccessToken(request: ApplicationRequest): String {
    val authorization = request.headers["Authorization"]
    if (authorization == null || authorization.take(5).lowercase() != "dpop ") {
        throw InvalidRequestException("Authorization header invalid or missing")
    }
    return authorization.substring(5)
}

private suspend fun validateClientAssertionJwt(clientAssertionJwt: String, clientId: String) {
    validateJwt(
        jwt = clientAssertionJwt,
        jwtName = "client_assertion",
        publicKey = null,
        checks = mapOf(
            WebTokenCheck.TRUST to "trusted_client_assertions",  // where to find CA
            WebTokenCheck.IDENT to clientId,
            WebTokenCheck.SUB to clientId,
            WebTokenCheck.ISS to clientId,
            WebTokenCheck.AUD to BackendEnvironment.getBaseUrl()
        ),
        certificateChainValidator = { chain, instant ->
            validateServerIdentityCertificateChain(
                ServerIdentity.CLIENT_ASSERTION, chain, instant)
        }
    )
}

// We do not allow "#", characters as they belong to fragment part of the URL which
// must not be present
private val plausibleUrl = Regex("^[^\\s'\"#]+\$")

