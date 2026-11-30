package org.multipaz.openid4vci.request

import io.ktor.client.HttpClient
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.readRawBytes
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.parameters
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.ApplicationRequest
import io.ktor.server.request.receiveParameters
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.toBase64Url
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.crypto.PublicKey
import org.multipaz.openid4vci.customization.NonceManager
import org.multipaz.webtoken.ChallengeInvalidException
import org.multipaz.openid4vci.util.IssuanceState
import org.multipaz.openid4vci.util.OpaqueIdType
import org.multipaz.openid4vci.util.SystemOfRecordAccess
import org.multipaz.openid4vci.util.authorizeWithDpop
import org.multipaz.openid4vci.util.codeToId
import org.multipaz.openid4vci.util.getSystemOfRecordUrl
import org.multipaz.openid4vci.util.idToCode
import org.multipaz.openid4vci.util.processInitialDPoP
import org.multipaz.openid4vci.util.respondWithNewClientAttestationChallenge
import org.multipaz.openid4vci.util.respondWithNewDPoPNonce
import org.multipaz.openid4vci.util.validateClientAssertion
import org.multipaz.openid4vci.util.validateClientAttestation
import org.multipaz.openid4vci.util.validateClientAttestationPoP
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.server.common.ServerException
import org.multipaz.util.Logger
import org.multipaz.util.parseToJsonElementBounded
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

private const val PRE_AUTHORIZED_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

/**
 * Takes control over authentication session after web-based user authentication. This is a
 * counterpart of the [pushedAuthorizationRequest]. It checks that (1) hash of code_verifier
 * supplied here matches code_challenge supplied to push authorization, (2) performs DPoP
 * authorization using the key established in push authorization. Once all the checks are done
 * it issues access token that can be used to request a credential and possibly a refresh token
 * that can be used to request more access tokens.
 */
suspend fun token(call: ApplicationCall) {
    val digest: ByteString?
    val parameters = call.receiveParameters()
    val grantType = parameters["grant_type"]
    Logger.d(TAG, "Received token request for grant_type '$grantType' with parameters: $parameters")
    val id = when (grantType) {
        "authorization_code" -> {
            val code = parameters["code"]
                ?: throw InvalidRequestException("'code' parameter missing")
            val codeVerifier = parameters["code_verifier"]
                ?: throw ServerException("invalid_grant", "'code_verifier' parameter missing")
            digest = ByteString(Crypto.digest(Algorithm.SHA256, codeVerifier.toByteArray()))
            codeToId(OpaqueIdType.REDIRECT, code)
        }
        "refresh_token" -> {
            val refreshToken = parameters["refresh_token"]
                ?: throw InvalidRequestException("'refresh_token' parameter missing")
            digest = null
            codeToId(OpaqueIdType.REFRESH_TOKEN, refreshToken)
        }
        PRE_AUTHORIZED_GRANT_TYPE -> {
            val code = parameters["pre-authorized_code"]
                ?: throw InvalidRequestException("'pre-authorized_code' parameter missing")
            digest = null
            codeToId(OpaqueIdType.PRE_AUTHORIZED, code)
        }
        else -> throw InvalidRequestException("invalid parameter 'grant_type'")
    }
    val state = IssuanceState.getIssuanceState(id)
    if (digest != null) {
        if (state.codeChallenge == digest) {
            state.codeChallenge = null  // challenge met
        } else {
            throw ServerException("invalid_grant", "authorization: bad code_verifier")
        }
    }
    if (grantType == PRE_AUTHORIZED_GRANT_TYPE && state.txCodeHash != null) {
        val txCode = parameters["tx_code"]
            ?: throw ServerException("invalid_request", "'tx_code' parameter missing")
        val txCodeHash =
            ByteString(Crypto.digest(Algorithm.SHA256, txCode.encodeToByteArray()))
        if (txCodeHash != state.txCodeHash) {
            // TODO: only allow certain number of attempts
            throw ServerException("invalid_grant", "incorrect 'tx_code' parameter value")
        }
    } else {
        if (parameters["tx_code"] != null) {
            throw InvalidRequestException("'tx_code' parameter must not be used")
        }
    }
    val initialPreauthorized = grantType == PRE_AUTHORIZED_GRANT_TYPE && state.clientId == null
    if (initialPreauthorized) {
        state.clientId = parameters["client_id"]
            ?: throw InvalidRequestException("'client_id' parameter missing")
    }
    // NB: attestationKey can be null there; a token will be issued anyway. However, if a
    // credential factory requires client attestation, credential will only be issued
    // if state.clientAttestationKey is not null
    val clientId = state.clientId!!
    val attestationKey = validateClientAttestation(call.request, clientId)
    if (initialPreauthorized) {
        if (state.clientAttestationKey != null) {
            throw IllegalStateException()
        }
        state.clientAttestationKey = attestationKey
    } else {
        if (state.clientAttestationKey != attestationKey) {
            throw InvalidRequestException("inconsistent client attestation key")
        }
    }
    val clientAttestationKey = state.clientAttestationKey
    if (clientAttestationKey != null) {
        try {
            validateClientAttestationPoP(call.request, clientId, clientAttestationKey)
        } catch (_: ChallengeInvalidException) {
            respondWithNewClientAttestationChallenge(call, NonceManager.get().token())
            return
        }
    }

    if (state.dpopKey != null) {
        try {
            authorizeWithDpop(
                request = call.request,
                publicKey = state.dpopKey!!,
                clientId = clientId,
                accessToken = null,
                isResourceServer = false,
                initial = false
            )
        } catch (_: ChallengeInvalidException) {
            respondWithNewDPoPNonce(call, NonceManager.get().token())
            return
        }
    } else {
        establishDPopKey(call.request, parameters, state)
    }
    state.redirectUri = null
    state.clientState = null
    val expiresIn = 60.minutes
    val accessToken = idToCode(OpaqueIdType.ACCESS_TOKEN, id, expiresIn)
    val refreshToken = idToCode(OpaqueIdType.REFRESH_TOKEN, id, Duration.INFINITE)
    if (state.systemOfRecordAuthCode != null) {
        val systemOfRecordUrl = BackendEnvironment.getSystemOfRecordUrl()
        // NB: this method stores System-of-Record access data (token and refresh_token) in the
        // database as plain text. This is OK for our simple implementation, but in real
        // deployments, it would be better to encrypt it using material from accessToken and
        // refreshToken as key. This way if an attacker gains access to database data, they still
        // would not be able to access System of Record.
        obtainSystemOfRecordToken(systemOfRecordUrl!!, state)
    }
    // If no refresh happens in a year, delete the record
    val refreshExpiration = Clock.System.now() + 365.days
    IssuanceState.updateIssuanceState(id, state, refreshExpiration)
    val nonces = NonceManager.get().token()
    nonces.dpopNonce?.let { call.response.header("DPoP-Nonce", it) }
    nonces.clientAttestationNonce?.let {
        call.response.header("OAuth-Client-Attestation-Challenge", it)
    }
    val responseJson = buildJsonObject {
        put("access_token", accessToken)
        put("refresh_token", refreshToken)
        put("expires_in", expiresIn.inWholeSeconds.toInt())
        put("token_type", "DPoP")
    }
    Logger.dJson(TAG, "Sending token response", responseJson)
    call.respondText(
        text = responseJson.toString(),
        contentType = ContentType.Application.Json
    )
}

private suspend fun establishDPopKey(
    request: ApplicationRequest,
    parameters: Parameters,
    state: IssuanceState
): PublicKey {
    check(state.dpopKey == null)
    if (state.clientAttestationKey == null && !validateClientAssertion(parameters, state.clientId!!)) {
        throw InvalidRequestException("clientId must be authenticated")
    }
    val dpopKey = processInitialDPoP(request) ?: throw InvalidRequestException("DPoP is required")
    authorizeWithDpop(
        request = request,
        publicKey = dpopKey,
        clientId = state.clientId!!,
        accessToken = null,
        isResourceServer = false,
        initial = true
    )
    state.dpopKey = dpopKey
    return dpopKey
}

private const val TAG = "token"

private suspend fun obtainSystemOfRecordToken(systemOfRecordUrl: String, state: IssuanceState) {
    val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
    val response = httpClient.submitForm(
        url = "$systemOfRecordUrl/token",
        formParameters = parameters {
            append("grant_type", "authorization_code")
            append("code", state.systemOfRecordAuthCode!!)
            append("code_verifier", state.systemOfRecordCodeVerifier!!.toByteArray().toBase64Url())
        }
    )
    val responseText = response.readRawBytes().decodeToString()
    if (response.status != HttpStatusCode.OK) {
        Logger.e(TAG, "token request error: ${response.status}: $responseText")
    }
    val parsedResponse = Json.parseToJsonElementBounded(responseText).jsonObject
    state.systemOfRecordAccess = SystemOfRecordAccess(
        parsedResponse["access_token"]!!.jsonPrimitive.content,
        accessTokenExpiration = Clock.System.now() +
                (parsedResponse["expires_in"]?.jsonPrimitive?.intOrNull ?: 60).seconds,
        refreshToken = parsedResponse["refresh_token"]!!.jsonPrimitive.content,
    )
    state.systemOfRecordCodeVerifier = null
    state.systemOfRecordAuthCode = null
}