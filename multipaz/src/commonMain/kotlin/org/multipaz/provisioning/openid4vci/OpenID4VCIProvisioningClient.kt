package org.multipaz.provisioning.openid4vci

import kotlinx.coroutines.CancellationException
import io.ktor.client.HttpClient
import io.ktor.client.request.forms.prepareForm
import io.ktor.client.request.headers
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.authority
import io.ktor.http.contentType
import io.ktor.http.encodeURLParameter
import io.ktor.http.parameters
import io.ktor.http.parseUrl
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationException
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.KeyBindingInfo
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.provisioning.CredentialNotificationEvent
import org.multipaz.provisioning.CredentialCertification
import org.multipaz.provisioning.Credentials
import org.multipaz.provisioning.KeyBindingType
import org.multipaz.provisioning.ProvisioningClient
import org.multipaz.provisioning.ProvisioningMetadata
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaProvider
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.Storage
import org.multipaz.util.Logger
import org.multipaz.util.fromBase64Url
import org.multipaz.util.isAndroidAttestation
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.readBodyBounded
import org.multipaz.util.readBodyPrefixBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.toBase64UrlBytes
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

internal class OpenID4VCIProvisioningClient(
    val clientPreferences: OpenID4VCIClientPreferences,
    val credentialOffer: CredentialOffer,
    val issuerConfiguration: IssuerConfiguration,
    val authorizationConfiguration: AuthorizationConfiguration,
    val secureArea: SecureArea,
    val authorizationData: OpenID4VCIAuthorizationData,
    val random: Random = Crypto.secureRandom,
    val httpTimeout: Duration = OPENID4VCI_REQUEST_TIMEOUT,
    private val configurationSelectedByCaller: Boolean = false,
): ProvisioningClient {
    init {
        require(httpTimeout.isFinite() && httpTimeout >= 1.milliseconds) {
            "httpTimeout must be finite and at least 1ms, got $httpTimeout"
        }
    }
    var configurationId: String = credentialOffer.configurationId
    var credentialIdentifier: String? = null
    var pkceCodeVerifier: String? = null
    var token: String? = null
    var tokenExpiration: Instant? = null
    var authorizationDPoPNonce: String? = null
    var issuerDPoPNonce: String? = null
    private var pendingNotificationId: String? = null
    var clientAttestationChallenge: String? = null
    var keyChallenge: String? = null
    var redirectState: String? = null
    var txRetry = false
    // Whether the authorization request used a scope that does not identify configurationId uniquely.
    private var ambiguousScopeRequested = false

    override suspend fun getMetadata(): ProvisioningMetadata {
        val fullMetadata = issuerConfiguration.provisioningMetadata
        val credentialId = configurationId
        val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
        val credentialMetadata = issuerConfiguration.getCredentialMetadata(
            credentialId,
            httpClient,
            clientPreferences
        )
        return ProvisioningMetadata(
            url = issuerConfiguration.url,
            display = fullMetadata.display,
            credentials = mapOf(credentialId to credentialMetadata)
        )
    }

    override suspend fun getAuthorizationChallenges(): List<AuthorizationChallenge> {
        if (token != null || authorizationData.refreshToken != null) {
            return listOf()
        }
        if (credentialOffer is CredentialOffer.PreauthorizedCode) {
            if (credentialOffer.txCode != null) {
                return listOf(AuthorizationChallenge.SecretText(
                    id = "tx",
                    retry = txRetry,
                    request = credentialOffer.txCode
                ))
            }
            obtainToken(preauthorizedCode = credentialOffer.preauthorizedCode)
            return listOf()
        }
        val authorizationEndpoint = authorizationConfiguration.authorizationEndpoint
            ?: throw IllegalStateException("Authorization server metadata: authorization_endpoint must be a string")
        validateHttpsUrl(authorizationEndpoint, "Authorization server 'authorization_endpoint'")
        val requestUri = performPushedAuthorizationRequest()
        return listOf(AuthorizationChallenge.OAuth(
            id = "oauth",
            url = buildString {
                append(authorizationEndpoint)
                append("?client_id=")
                append(clientPreferences.clientId.encodeURLParameter())
                append("&request_uri=")
                append(requestUri.encodeURLParameter())
            },
            state = redirectState!!,
        ))
    }

    override suspend fun authorize(response: AuthorizationResponse) {
        when (response) {
            is AuthorizationResponse.OAuth -> processOauthResponse(response.parameterizedRedirectUrl)
            is AuthorizationResponse.SecretText -> processSecretTextResponse(response.secret)
        }
    }

    override suspend fun getAuthorizationData(): ByteString? =
        if (authorizationData.refreshToken == null) {
            null
        } else {
            authorizationData.toCbor()
        }

    override suspend fun getKeyBindingChallenge(): String {
        val credentialConfiguration =
            issuerConfiguration.provisioningMetadata.credentials[configurationId]!!
        if (credentialConfiguration.keyBindingType == KeyBindingType.Keyless) {
            throw IllegalStateException("getKeyBindingChallenge must not be called for keyless credentials")
        }
        // obtain c_nonce (serves as challenge for the device-bound key)
        val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
        Logger.d(TAG, "Requesting nonce from ${issuerConfiguration.nonceEndpoint}")
        val responseText = withOpenId4VciTimeout(
            timeout = httpTimeout,
            label = "Nonce",
        ) {
            httpClient.preparePost(issuerConfiguration.nonceEndpoint!!).execute { nonceResponse ->
                if (nonceResponse.status != HttpStatusCode.OK) {
                    throw IllegalStateException("Error getting a nonce")
                }
                Logger.i(TAG, "Got successful response for nonce request")
                // A fresh DPoP nonce might or might not be given
                nonceResponse.headers["DPoP-Nonce"]?.let { issuerDPoPNonce = it }
                nonceResponse.readBodyBounded(
                    maxBytes = MAX_OPENID4VCI_RESPONSE_BYTES,
                    label = "Nonce",
                ).decodeToString()
            }
        }
        val json = Json.parseToJsonElementBounded(responseText).jsonObject
        Logger.dJson(TAG, "Received nonce response", json)
        val cNonce = json.string("c_nonce")
        keyChallenge = cNonce
        return cNonce
    }

    override suspend fun obtainCredentials(keyInfo: KeyBindingInfo): Credentials {
        pendingNotificationId = null
        refreshAccessIfNeeded()
        val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!

        // without a nonce we may need to retry
        var retry = true
        val credentialMetadata =
            issuerConfiguration.provisioningMetadata.credentials[configurationId]!!
        val credentialConfiguration =
            issuerConfiguration.credentialConfigurations[configurationId]!!
        val keyProofs = buildKeyProofs(keyInfo, credentialConfiguration)
        val dpopKey = getDPopKey()
        val requestBody = buildJsonObject {
            val credId = credentialIdentifier
            if (credId != null) {
                put("credential_identifier", credId)
            } else {
                put("credential_configuration_id", configurationId)
            }
            if (keyProofs != null) {
                put("proofs", keyProofs)
            }
        }
        Logger.dJson(TAG, "Sending credential request to ${issuerConfiguration.credentialEndpoint}", requestBody)
        var responseText: String
        while (true) {
            val dpop = OpenID4VCIUtil.generateDPoP(
                dpopKey = dpopKey,
                clientId = clientPreferences.clientId,
                requestUrl = issuerConfiguration.credentialEndpoint,
                dpopNonce = issuerDPoPNonce,
                accessToken = token
            )
            Logger.dJwt(TAG, "Credential DPoP JWT", dpop)
            val attemptResult = withOpenId4VciTimeout(
                timeout = httpTimeout,
                label = "Credential",
            ) {
                httpClient.preparePost(issuerConfiguration.credentialEndpoint) {
                    headers {
                        append("Authorization", "DPoP $token")
                        append("DPoP", dpop)
                        contentType(ContentType.Application.Json)
                    }
                    setBody(requestBody.toString())
                }.execute { credentialResponse ->
                    if (credentialResponse.headers.contains("DPoP-Nonce")) {
                        issuerDPoPNonce = credentialResponse.headers["DPoP-Nonce"]!!
                        if (retry && credentialResponse.status != HttpStatusCode.OK) {
                            return@execute null
                        }
                    }
                    if (credentialResponse.status != HttpStatusCode.OK) {
                        val errText = credentialResponse
                            .readBodyPrefixBounded(MAX_OPENID4VCI_ERROR_SNIPPET_BYTES)
                            .decodeToString()
                        Logger.e(TAG, "Credential request error: ${credentialResponse.status} $errText")
                        throw IllegalStateException(
                            "Error getting a credential issued: ${credentialResponse.status} $errText"
                        )
                    }
                    credentialResponse.readBodyBounded(
                        maxBytes = MAX_OPENID4VCI_CREDENTIAL_RESPONSE_BYTES,
                        label = "Credential",
                    ).decodeToString()
                }
            }
            if (attemptResult == null) {
                retry = false // don't retry more than once
                Logger.e(TAG, "Retry with a fresh DPoP nonce")
                continue  // retry with the nonce
            }
            responseText = attemptResult
            break
        }
        Logger.i(TAG, "Got successful response for credential request")

        val response = Json.parseToJsonElementBounded(responseText) as JsonObject
        Logger.dJson(TAG, "Received credential response", response)
        response["notification_id"]?.let {
            val notificationId = (it as? JsonPrimitive)?.takeIf { value ->
                value.isString && value.content.isNotEmpty()
            }?.content ?: throw IllegalStateException("Credential response: invalid notification_id")
            pendingNotificationId = notificationId
        }
        val serializedCredentials = response["credentials"]!!.jsonArray.map {
            if (it !is JsonObject) {
                throw IllegalStateException("Credential must be represented as json string")
            }
            val text = it.string("credential")
            when (credentialMetadata.format) {
                is CredentialFormat.Mdoc -> text.fromBase64Url()
                is CredentialFormat.SdJwt -> text.encodeToByteString()
            }
        }
        val display = if (response.containsKey("display")) {
            JsonParsing("Credentials").extractDisplay(response, httpClient, clientPreferences)
        } else {
            null
        }
        val ids = extractCredentialIds(keyInfo, serializedCredentials.size)
        if (serializedCredentials.isEmpty() || serializedCredentials.size != ids.size) {
            throw IllegalStateException(
                "Issuer returned ${serializedCredentials.size} credentials, expected ${ids.size}"
            )
        }
        val idAndData = serializedCredentials.zip(ids).map { (data, id) ->
            CredentialCertification(id, data)
        }
        return Credentials(idAndData, display)
    }

    override suspend fun notifyCredentialResult(event: CredentialNotificationEvent) {
        val notificationId = pendingNotificationId ?: return
        pendingNotificationId = null
        val notificationEndpoint = issuerConfiguration.notificationEndpoint ?: return
        val eventValue = when (event) {
            CredentialNotificationEvent.ACCEPTED -> "credential_accepted"
            CredentialNotificationEvent.FAILURE -> "credential_failure"
            CredentialNotificationEvent.DELETED -> "credential_deleted"
        }
        try {
            refreshAccessIfNeeded()
            val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
            sendNotification(
                httpClient = httpClient,
                endpoint = notificationEndpoint,
                notificationId = notificationId,
                event = eventValue,
                dpopKey = getDPopKey()
            )
        } catch (err: CancellationException) {
            throw err
        } catch (err: Exception) {
            Logger.e(TAG, "Failed to send credential notification: $eventValue", err)
        }
    }

    private suspend fun sendNotification(
        httpClient: HttpClient,
        endpoint: String,
        notificationId: String,
        event: String,
        dpopKey: AsymmetricKey
    ) {
        var retry = true
        val requestBody = buildJsonObject {
            put("notification_id", notificationId)
            put("event", event)
        }
        Logger.dJson(TAG, "Sending notification request to $endpoint", requestBody)
        while (true) {
            val dpop = OpenID4VCIUtil.generateDPoP(
                dpopKey = dpopKey,
                clientId = clientPreferences.clientId,
                requestUrl = endpoint,
                dpopNonce = issuerDPoPNonce,
                accessToken = token
            )
            val shouldRetry = withOpenId4VciTimeout(
                timeout = minOf(httpTimeout, OPENID4VCI_FETCH_TIMEOUT),
                label = "Notification",
            ) {
                httpClient.preparePost(endpoint) {
                    headers {
                        append("Authorization", "DPoP $token")
                        append("DPoP", dpop)
                        contentType(ContentType.Application.Json)
                    }
                    setBody(requestBody.toString())
                }.execute { response ->
                    if (response.headers.contains("DPoP-Nonce")) {
                        issuerDPoPNonce = response.headers["DPoP-Nonce"]!!
                        if (retry && response.status.value !in 200..299) {
                            return@execute true
                        }
                    }
                    if (response.status.value !in 200..299) {
                        val responseText = response
                            .readBodyPrefixBounded(MAX_OPENID4VCI_ERROR_SNIPPET_BYTES)
                            .decodeToString()
                        Logger.e(TAG, "Notification request error: ${response.status} $responseText")
                    } else {
                        Logger.i(TAG, "Got successful response for notification request")
                    }
                    false
                }
            }
            if (shouldRetry) {
                retry = false
                Logger.d(TAG, "Retry notification with a fresh DPoP nonce")
                continue
            }
            break
        }
    }

    private suspend fun buildKeyProofs(
        keyInfo: KeyBindingInfo,
        credentialConfiguration: CredentialConfiguration
    ): JsonElement? =
        when (keyInfo) {
            KeyBindingInfo.Keyless -> null
            is KeyBindingInfo.OpenidProofOfPossession -> buildJsonObject {
                putJsonArray("jwt") {
                    for (jwt in keyInfo.jwtList) {
                        Logger.dJwt(TAG, "Proof of Possession JWT", jwt)
                        add(jwt)
                    }
                }
            }
            is KeyBindingInfo.Attestation -> buildJsonObject {
                if (credentialConfiguration.useAndroidAttestation &&
                    isAndroidAttestation(keyInfo.attestations.first().keyAttestation.certChain)) {
                    putJsonArray("android_keystore_attestation") {
                        Logger.i(TAG, "Using android_keystore_attestation proof")
                        for (attestation in keyInfo.attestations) {
                            // NB: root is included per-spec. Our server accepts the chain with
                            // or without the root.
                            add(attestation.keyAttestation.certChain!!.toX5c(excludeRoot = false))
                        }
                    }
                } else {
                    val backend = BackendEnvironment.getInterface(OpenID4VCIBackend::class)!!
                    val jwtKeyAttestation = backend.createJwtKeyAttestation(
                        credentialKeyAttestations = keyInfo.attestations,
                        challenge = keyChallenge!!
                    )
                    Logger.dJwt(TAG, "Key Attestation JWT", jwtKeyAttestation)
                    putJsonArray("attestation") {
                        add(jwtKeyAttestation)
                    }
                }
            }
        }

    private fun extractCredentialIds(keyInfo: KeyBindingInfo, count: Int): List<String> =
        when (keyInfo) {
            KeyBindingInfo.Keyless -> List(count) { "" }
            is KeyBindingInfo.OpenidProofOfPossession -> keyInfo.jwtList.map { jwt ->
                val headerB64 = jwt.substringBefore('.')
                val header = Json.parseToJsonElementBounded(
                    headerB64.fromBase64Url().decodeToString()
                )
                val headerObj = header.jsonObject
                headerObj["kid"]?.jsonPrimitive?.content
                    ?: headerObj["jwk"]?.jsonObject?.get("kid")?.jsonPrimitive?.content
                    ?: ""
            }
            is KeyBindingInfo.Attestation -> keyInfo.attestations.map { it.credentialId }
        }

    private suspend fun performPushedAuthorizationRequest(): String {
        val parEndpoint = authorizationConfiguration.pushedAuthorizationRequestEndpoint
            ?: throw IllegalStateException("Authorization server metadata: pushed_authorization_request_endpoint must be a string")
        if (!authorizationConfiguration.codeResponseTypeSupported) {
            throw IllegalStateException("response type 'code' is not supported")
        }
        if (!authorizationConfiguration.s256CodeChallengeSupported) {
            throw IllegalStateException("challenge type 'S256' is not supported")
        }
        maybeObtainClientAttestationChallenge()

        pkceCodeVerifier = random.nextBytes(32).toBase64UrlBytes()
        val codeChallenge = Crypto.digest(
            Algorithm.SHA256,
            pkceCodeVerifier!!.encodeToByteString()
        ).toBase64Url()

        // Attempt to use scope. We prefer scopes to authorization_details, but a scope is only
        // unambiguous if scope and credential format identify this credential id uniquely. An
        // ambiguous scope is still used if the authorization server does not advertise support
        // for 'openid_credential' authorization details (RFC 9396 section 10), since such a server
        // may reject them outright. The credential request names the configuration id either way.
        val credentialMap = issuerConfiguration.provisioningMetadata.credentials
        val configurationId = this.configurationId
        val credentialMetadata = credentialMap[configurationId]!!
        ambiguousScopeRequested = false
        val scope = issuerConfiguration.credentialConfigurations[configurationId]!!.scope
            ?.let { provisionalScope ->
                for ((id, config) in issuerConfiguration.credentialConfigurations) {
                    if (provisionalScope == config.scope && id != configurationId &&
                        credentialMetadata.format.formatId == credentialMap[id]!!.format.formatId) {
                        if (authorizationConfiguration.openIdCredentialAuthorizationDetailsSupported) {
                            Logger.w(TAG, "Scope does not uniquely identify credential for configuration id " +
                                "'$configurationId', using authorization_details")
                            return@let null
                        }
                        Logger.w(TAG, "Scope does not uniquely identify credential for configuration id " +
                            "'$configurationId', but authorization server does not advertise " +
                            "'openid_credential' authorization details, using scope")
                        ambiguousScopeRequested = true
                        break
                    }
                }
                provisionalScope
            }

        val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
        var retryCount = 0
        val dpopKey = getDPopKey()
        var responseText: String

        while (true) {
            // retry loop for DPoP nonce
            val dpop = OpenID4VCIUtil.generateDPoP(
                dpopKey = dpopKey,
                clientId = clientPreferences.clientId,
                requestUrl = parEndpoint,
                dpopNonce = authorizationDPoPNonce,
                accessToken = null
            )
            val walletAttestationPoP = if (authorizationConfiguration.clientAuthentication == ClientAuthenticationType.CLIENT_ATTESTATION) {
                val key = obtainWalletAttestation()
                OpenID4VCIUtil.createWalletAttestationPoP(
                    clientId = clientPreferences.clientId,
                    key = key,
                    authenticationServerIdentifier = authorizationConfiguration.identifier,
                    challenge = clientAttestationChallenge
                )
            } else {
                null
            }
            val clientAssertion = if (authorizationConfiguration.clientAuthentication == ClientAuthenticationType.CLIENT_ASSERTION) {
                OpenID4VCIUtil.createClientAssertion(authorizationConfiguration.identifier)
            } else {
                null
            }
            val redirectState = createUniqueStateValue(random)
            this.redirectState = redirectState

            val parParams = buildJsonObject {
                if (scope != null) {
                    put("scope", scope)
                } else {
                    put("authorization_details", buildJsonArray {
                        addJsonObject {
                            put("type", OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE)
                            put("credential_configuration_id", configurationId)
                            putJsonArray("locations") {
                                add(issuerConfiguration.url)
                            }
                        }
                    })
                }
                put("resource", issuerConfiguration.url)
                if (credentialOffer is CredentialOffer.AuthorizationCode) {
                    val issuerState = credentialOffer.issuerState
                    if (issuerState != null) {
                        put("issuer_state", issuerState)
                    }
                }
                if (clientAssertion != null) {
                    put("client_assertion", clientAssertion)
                    put(
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    )
                }
                put("response_type", "code")
                put("code_challenge_method", "S256")
                put("redirect_uri", clientPreferences.redirectUrl)
                put("code_challenge", codeChallenge)
                put("client_id", clientPreferences.clientId)
                put("state", redirectState)
            }
            Logger.dJson(
                TAG,
                "Sending PAR request to $parEndpoint",
                parParams
            )

            Logger.dJwt(TAG, "PAR DPoP JWT", dpop)
            clientAssertion?.let { Logger.dJwt(TAG, "PAR Client Assertion JWT", it) }
            authorizationData.walletAttestation?.let { Logger.dJwt(TAG, "PAR OAuth-Client-Attestation JWT", it) }
            walletAttestationPoP?.let { Logger.dJwt(TAG, "PAR OAuth-Client-Attestation-PoP JWT", it) }

            val parResponseText = withOpenId4VciTimeout(
                timeout = httpTimeout,
                label = "PAR",
            ) {
                httpClient.prepareForm(
                    url = parEndpoint,
                    formParameters = parameters {
                        if (scope != null) {
                            append("scope", scope)
                        } else {
                            append("authorization_details", buildJsonArray {
                                addJsonObject {
                                    put("type", OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE)
                                    put("credential_configuration_id", configurationId)
                                    putJsonArray("locations") {
                                        add(issuerConfiguration.url)
                                    }
                                }
                            }.toString())
                        }
                        append("resource", issuerConfiguration.url)
                        if (credentialOffer is CredentialOffer.AuthorizationCode) {
                            val issuerState = credentialOffer.issuerState
                            if (issuerState != null) {
                                append("issuer_state", issuerState)
                            }
                        }
                        if (clientAssertion != null) {
                            append("client_assertion", clientAssertion)
                            append(
                                "client_assertion_type",
                                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                            )
                        }
                        append("response_type", "code")
                        append("code_challenge_method", "S256")
                        append("redirect_uri", clientPreferences.redirectUrl)
                        append("code_challenge", codeChallenge)
                        append("client_id", clientPreferences.clientId)
                        append("state", redirectState)
                    }
                ) {
                    headers {
                        append("DPoP", dpop)
                        if (authorizationData.walletAttestation != null) {
                            append("OAuth-Client-Attestation", authorizationData.walletAttestation!!)
                            append("OAuth-Client-Attestation-PoP", walletAttestationPoP!!)
                        }
                    }
                }.execute { response ->
                    response.headers["DPoP-Nonce"]?.let { authorizationDPoPNonce = it }
                    response.headers["OAuth-Client-Attestation-Challenge"]?.let { clientAttestationChallenge = it }
                    if (response.status == HttpStatusCode.Created) {
                        response.readBodyBounded(
                            maxBytes = MAX_OPENID4VCI_RESPONSE_BYTES,
                            label = "PAR",
                        ).decodeToString()
                    } else {
                        val errorText = response
                            .readBodyPrefixBounded(MAX_OPENID4VCI_ERROR_SNIPPET_BYTES)
                            .decodeToString()
                        Logger.e(TAG, "PAR request error: ${response.status}: $errorText")
                        null
                    }
                }
            }
            if (parResponseText != null) {
                responseText = parResponseText
                break
            }
            if (retryCount == 0) {
                retryCount++
                if (authorizationDPoPNonce != null) {
                    continue  // retry the request with the nonce
                }
            }
            throw IllegalStateException("Error establishing authenticated channel with issuer")
        }
        val parsedResponse = Json.parseToJsonElementBounded(responseText).jsonObject
        Logger.dJson(TAG, "Received PAR response", parsedResponse)
        return parsedResponse.string("request_uri")
    }

    private suspend fun obtainWalletAttestation(): AsymmetricKey {
        val secureArea = BackendEnvironment.getInterface(SecureAreaProvider::class)!!.get()
        val endpoint = Url(
            authorizationConfiguration.pushedAuthorizationRequestEndpoint
                ?: authorizationConfiguration.tokenEndpoint
        )
        // https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-01
        // Section 6.1. "Client Instance Tracking Across Authorization Servers" recommends
        // using different keys for different servers. We go even further and obtain a fresh
        // wallet attestation for every session. Perhaps this should be made configurable; in
        // such case walletAttestation and walletAttestationKeyAlias should be cached based on
        // endpoint.authority value.
        val keyInfo = secureArea.createKey(
            alias = null,
            createKeySettings = CreateKeySettings(
                algorithm = authorizationConfiguration.clientAttestationSigningAlgorithm,
                nonce = endpoint.authority.encodeToByteString()
            )
        )
        authorizationData.walletAttestationKeyAlias = keyInfo.alias
        val backend = BackendEnvironment.getInterface(OpenID4VCIBackend::class)!!
        authorizationData.walletAttestation =
            backend.createJwtWalletAttestation(keyInfo.attestation)
        return AsymmetricKey.anonymous(secureArea, keyInfo.alias)
    }

    private suspend fun processOauthResponse(parameterizedRedirectUrl: String) {
        Logger.d(TAG, "Processing OAuth redirect URL: $parameterizedRedirectUrl")
        val navigatedUrl = Url(parameterizedRedirectUrl)
        if (navigatedUrl.parameters["state"] != redirectState) {
            throw IllegalStateException("Openid4Vci: state parameter value mismatch")
        }
        releaseStateValue(redirectState!!)
        redirectState = null
        val iss = navigatedUrl.parameters["iss"]
        if (authorizationConfiguration.authorizationResponseIssParameterSupported && iss == null) {
            throw IllegalStateException(
                "Openid4Vci: missing required 'iss' parameter in authorization response"
            )
        }
        if (iss != null && iss != authorizationConfiguration.identifier) {
            throw IllegalStateException(
                "Openid4Vci: authorization response 'iss' mismatch (expected " +
                    "'${authorizationConfiguration.identifier}', got '$iss')"
            )
        }
        val error = navigatedUrl.parameters["error"]
        if (error != null) {
            val description = navigatedUrl.parameters["error_description"]
            throw AuthorizationException(error, description)
        }
        val code = navigatedUrl.parameters["code"]
            ?: throw IllegalStateException("Openid4Vci: no code in authorization response")
        obtainToken(authorizationCode = code, codeVerifier = pkceCodeVerifier!!)
        pkceCodeVerifier = null
    }

    private suspend fun processSecretTextResponse(secret: String) {
        Logger.d(TAG, "Processing secret text response")
        val credentialOffer = this.credentialOffer as CredentialOffer.PreauthorizedCode
        obtainToken(preauthorizedCode = credentialOffer.preauthorizedCode, txCode = secret)
    }

    private suspend fun obtainToken(
        refreshToken: String? = null,
        authorizationCode: String? = null,
        preauthorizedCode: String? = null,
        txCode: String? = null,  // pin or other transaction code
        codeVerifier: String? = null
    ) {
        if (refreshToken == null && authorizationCode == null && preauthorizedCode == null) {
            throw IllegalArgumentException("No authorizations provided")
        }
        // A client attestation challenge is single-use, so every token request needs a fresh
        // one: an authorization code follows a PAR request that has already spent its
        // challenge, and a refresh starts without any.
        maybeObtainClientAttestationChallenge()
        val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
        var retried = false
        val dpopKey = getDPopKey()

        // When dpop nonce is null, this loop will run twice, first request will return with error,
        // but will provide fresh, dpop nonce and the second request will get fresh access data.
        while (true) {
            val dpop = OpenID4VCIUtil.generateDPoP(
                dpopKey = dpopKey,
                clientId = clientPreferences.clientId,
                requestUrl = authorizationConfiguration.tokenEndpoint,
                dpopNonce = authorizationDPoPNonce,
                accessToken = null
            )
            val walletAttestationPoP = if (authorizationConfiguration.clientAuthentication == ClientAuthenticationType.CLIENT_ATTESTATION) {
                val key = if (authorizationData.walletAttestation == null) {
                    // For pre-authorized code case, this is where the session is initialized.
                    obtainWalletAttestation()
                } else {
                    AsymmetricKey.anonymous(
                        secureArea = BackendEnvironment.getInterface(SecureAreaProvider::class)!!.get(),
                        alias = authorizationData.walletAttestationKeyAlias!!
                    )
                }
                OpenID4VCIUtil.createWalletAttestationPoP(
                    clientId = clientPreferences.clientId,
                    key = key,
                    authenticationServerIdentifier = authorizationConfiguration.identifier,
                    challenge = clientAttestationChallenge
                )
            } else {
                null
            }
            val clientAssertion = if (authorizationConfiguration.clientAuthentication == ClientAuthenticationType.CLIENT_ASSERTION) {
                OpenID4VCIUtil.createClientAssertion(authorizationConfiguration.identifier)
            } else {
                null
            }

            val tokenParams = buildJsonObject {
                if (refreshToken != null) {
                    put("grant_type", "refresh_token")
                    put("refresh_token", refreshToken)
                } else if (authorizationCode != null) {
                    put("grant_type", "authorization_code")
                    put("code", authorizationCode)
                } else if (preauthorizedCode != null) {
                    put("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
                    put("pre-authorized_code", preauthorizedCode)
                    if (txCode != null) {
                        put("tx_code", txCode)
                    }
                    put("authorization_details", buildJsonArray {
                        addJsonObject {
                            put("type", OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE)
                            put("credential_configuration_id", configurationId)
                            putJsonArray("locations") {
                                add(issuerConfiguration.url)
                            }
                        }
                    })
                }
                put("resource", issuerConfiguration.url)
                if (codeVerifier != null) {
                    put("code_verifier", codeVerifier)
                }
                if (clientAssertion != null) {
                    put("client_assertion", clientAssertion)
                    put(
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    )
                }
                put("client_id", clientPreferences.clientId)
                put("redirect_uri", clientPreferences.redirectUrl)
            }
            Logger.dJson(
                TAG,
                "Sending token request to ${authorizationConfiguration.tokenEndpoint}",
                tokenParams
            )

            Logger.dJwt(TAG, "Token DPoP JWT", dpop)
            clientAssertion?.let { Logger.dJwt(TAG, "Token Client Assertion JWT", it) }
            authorizationData.walletAttestation?.let { Logger.dJwt(TAG, "Token OAuth-Client-Attestation JWT", it) }
            walletAttestationPoP?.let { Logger.dJwt(TAG, "Token OAuth-Client-Attestation-PoP JWT", it) }

            var retryForTxCode = false
            val tokenResponseString = withOpenId4VciTimeout(
                timeout = httpTimeout,
                label = "Token",
            ) {
                httpClient.prepareForm(
                    url = authorizationConfiguration.tokenEndpoint,
                    formParameters = parameters {
                        if (refreshToken != null) {
                            append("grant_type", "refresh_token")
                            append("refresh_token", refreshToken)
                        } else if (authorizationCode != null) {
                            append("grant_type", "authorization_code")
                            append("code", authorizationCode)
                        } else if (preauthorizedCode != null) {
                            append("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
                            append("pre-authorized_code", preauthorizedCode)
                            if (txCode != null) {
                                append("tx_code", txCode)
                            }
                            append("authorization_details", buildJsonArray {
                                addJsonObject {
                                    put("type", OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE)
                                    put("credential_configuration_id", configurationId)
                                    putJsonArray("locations") {
                                        add(issuerConfiguration.url)
                                    }
                                }
                            }.toString())
                        }
                        append("resource", issuerConfiguration.url)
                        if (codeVerifier != null) {
                            append("code_verifier", codeVerifier)
                        }
                        if (clientAssertion != null) {
                            append("client_assertion", clientAssertion)
                            append(
                                "client_assertion_type",
                                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                            )
                        }
                        append("client_id", clientPreferences.clientId)
                        append("redirect_uri", clientPreferences.redirectUrl)
                    }
                ) {
                    headers {
                        append("DPoP", dpop)
                        append("Content-Type", "application/x-www-form-urlencoded")
                        if (authorizationData.walletAttestation != null) {
                            append("OAuth-Client-Attestation", authorizationData.walletAttestation!!)
                            append("OAuth-Client-Attestation-PoP", walletAttestationPoP!!)
                        }
                    }
                }.execute { response ->
                    response.headers["DPoP-Nonce"]?.let { authorizationDPoPNonce = it }
                    response.headers["OAuth-Client-Attestation-Challenge"]?.let { clientAttestationChallenge = it }
                    if (response.status != HttpStatusCode.OK) {
                        if (preauthorizedCode != null && txCode != null) {
                            // Transaction Code may be wrong
                            val errResponseText = response.readBodyBounded(
                                maxBytes = MAX_OPENID4VCI_ERROR_RESPONSE_BYTES,
                                label = "Token error",
                            ).decodeToString()
                            val errResponse = Json.parseToJsonElementBounded(errResponseText) as JsonObject
                            if (errResponse.string("error") == "invalid_grant") {
                                // NB: we do not know if the pre-authorized code is wrong (or expired)
                                // or tx_code was mis-entered. Assume it is the latter
                                txRetry = true
                                retryForTxCode = true
                                return@execute null
                            }
                            val errSnippet = errResponseText.take(MAX_OPENID4VCI_ERROR_SNIPPET_BYTES)
                            if (!retried && authorizationDPoPNonce != null) {
                                Logger.e(TAG, "DPoP nonce refreshed: $errSnippet")
                                return@execute null
                            }
                            Logger.e(TAG, "Token request error: ${response.status} $errSnippet")
                        } else {
                            val errSnippet = response
                                .readBodyPrefixBounded(MAX_OPENID4VCI_ERROR_SNIPPET_BYTES)
                                .decodeToString()
                            if (!retried && authorizationDPoPNonce != null) {
                                Logger.e(TAG, "DPoP nonce refreshed: $errSnippet")
                                return@execute null
                            }
                            Logger.e(TAG, "Token request error: ${response.status} $errSnippet")
                        }
                        throw IllegalStateException(
                            if (authorizationCode != null) {
                                "Authorization code rejected by the issuer"
                            } else if (preauthorizedCode != null) {
                                "Pre-authorized code rejected by the issuer"
                            } else {
                                "Refresh token (seed credential) rejected by the issuer"
                            }
                        )
                    }
                    response.readBodyBounded(
                        maxBytes = MAX_OPENID4VCI_TOKEN_RESPONSE_BYTES,
                        label = "Token",
                    ).decodeToString()
                }
            }
            if (retryForTxCode) {
                return
            }
            if (tokenResponseString == null) {
                retried = true
                continue
            }
            val tokenResponse = Json.parseToJsonElementBounded(tokenResponseString) as JsonObject
            Logger.dJson(TAG, "Received token response", tokenResponse)
            val newAccessToken = tokenResponse.string("access_token")
            val duration = tokenResponse.integer("expires_in")
            val newTokenExpiration = Clock.System.now() + duration.seconds
            val newRefreshToken = tokenResponse.stringOrNull("refresh_token")
            val authorizationDetails = tokenResponse.arrayOrNull("authorization_details")
            val openIdCredentialDetails = authorizationDetails
                ?.filterIsInstance<JsonObject>()
                ?.filter { it.stringOrNull("type") == OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE }
                ?: emptyList()
            val selectedDetail = openIdCredentialDetails.firstOrNull {
                it.stringOrNull("credential_configuration_id") == configurationId
            }
            // An ambiguous scope also authorizes other configurations, so the authorization server may
            // return authorization details only for one of those. The credential request must then use
            // their credential identifiers (OpenID4VCI 1.0 section 8.2), which would request a different
            // credential than the one selected, so fail instead of switching configurations.
            if (ambiguousScopeRequested && selectedDetail == null && openIdCredentialDetails.isNotEmpty()) {
                throw IllegalStateException(
                    "Token response authorization_details do not include credential_configuration_id " +
                        "'$configurationId' that was requested with a scope shared by other configurations"
                )
            }
            if (configurationSelectedByCaller && selectedDetail == null && openIdCredentialDetails.isNotEmpty()) {
                throw IllegalStateException(
                    "Token response authorization_details do not include credential_configuration_id " +
                        "'$configurationId' that was selected from the credential offer"
                )
            }
            val matchedDetail = selectedDetail ?: openIdCredentialDetails.firstOrNull()
            var updatedConfigId: String? = null
            var newCredentialIdentifier: String? = null
            if (matchedDetail != null) {
                val locations = matchedDetail.arrayOrNull("locations")
                if (locations != null) {
                    val locationStrings = locations.map {
                        if (it !is JsonPrimitive || !it.isString) {
                            throw IllegalStateException(
                                "Token response authorization_details: 'locations' elements must be strings"
                            )
                        }
                        it.content
                    }
                    if (issuerConfiguration.url !in locationStrings) {
                        throw IllegalStateException(
                            "Token response authorization_details 'locations' $locationStrings " +
                                "does not include issuer '${issuerConfiguration.url}'"
                        )
                    }
                }
                val respConfigId = matchedDetail.string("credential_configuration_id")
                if (respConfigId != configurationId) {
                    if (refreshToken != null) {
                        throw IllegalStateException(
                            "Token refresh response authorization_details switched " +
                                "credential_configuration_id from '$configurationId' to '$respConfigId'"
                        )
                    }
                    if (!issuerConfiguration.credentialConfigurations.containsKey(respConfigId)) {
                        throw IllegalStateException(
                            "Token response authorization_details specifies unknown credential_configuration_id '$respConfigId'"
                        )
                    }
                    Logger.w(
                        TAG,
                        "Token response authorization_details credential_configuration_id '$respConfigId' " +
                            "differs from offer configurationId '$configurationId'; using '$respConfigId'"
                    )
                    updatedConfigId = respConfigId
                }
                val identifiers = matchedDetail.array("credential_identifiers")
                if (identifiers.isEmpty()) {
                    throw IllegalStateException(
                        "Token response authorization_details: credential_identifiers must not be empty"
                    )
                }
                val firstIdentifier = identifiers.first()
                if (firstIdentifier !is JsonPrimitive || !firstIdentifier.isString || firstIdentifier.content.isEmpty()) {
                    throw IllegalStateException(
                        "Token response authorization_details: credential_identifiers elements must be non-empty strings"
                    )
                }
                newCredentialIdentifier = firstIdentifier.content
            }
            token = newAccessToken
            tokenExpiration = newTokenExpiration
            if (newRefreshToken != null) {
                authorizationData.refreshToken = newRefreshToken
            }
            if (updatedConfigId != null) {
                configurationId = updatedConfigId
                authorizationData.configurationId = updatedConfigId
            }
            credentialIdentifier = newCredentialIdentifier
            return
        }
    }

    private suspend fun maybeObtainClientAttestationChallenge() {
        if (authorizationConfiguration.clientAuthentication == ClientAuthenticationType.CLIENT_ATTESTATION) {
            // Using client attestation. Check if we need to get a fresh challenge
            if (authorizationConfiguration.challengeEndpoint != null) {
                Logger.d(TAG, "Requesting client attestation challenge from ${authorizationConfiguration.challengeEndpoint}")
                val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
                val responseText = withOpenId4VciTimeout(
                    timeout = httpTimeout,
                    label = "Client attestation challenge",
                ) {
                    httpClient.preparePost(authorizationConfiguration.challengeEndpoint).execute { response ->
                        if (response.status != HttpStatusCode.OK) {
                            throw IllegalStateException("Error getting a challenge")
                        }
                        Logger.i(TAG, "Got successful response for challenge request")
                        // DPoP nonce might or might not be given; keep the one we have if not.
                        response.headers["DPoP-Nonce"]?.let { authorizationDPoPNonce = it }
                        response.readBodyBounded(
                            maxBytes = MAX_OPENID4VCI_RESPONSE_BYTES,
                            label = "Client attestation challenge",
                        ).decodeToString()
                    }
                }
                val json = Json.parseToJsonElementBounded(responseText).jsonObject
                Logger.dJson(TAG, "Received client attestation challenge response", json)
                clientAttestationChallenge = json.string("attestation_challenge")
            }
        }
    }

    private suspend fun refreshAccessIfNeeded() {
        if (token == null && authorizationData.refreshToken == null) {
            throw IllegalStateException("Not authorized")
        }
        val expiration = tokenExpiration
        if (expiration != null && Clock.System.now() + 30.seconds < expiration) {
            // No need to refresh.
            return
        }
        obtainToken(
            refreshToken = authorizationData.refreshToken
                ?: throw IllegalStateException("refresh token was not issued")
        )
        Logger.i(TAG, "Refreshed access tokens")
    }

    private suspend fun getDPopKey(): AsymmetricKey {
        val alias = authorizationData.dpopKeyAlias
        return if (alias != null) {
            AsymmetricKey.anonymous(secureArea, alias)
        } else {
            val keyInfo = secureArea.createKey(
                alias = null,
                createKeySettings = CreateKeySettings(
                    algorithm = authorizationConfiguration.dpopSigningAlgorithm
                )
            )
            authorizationData.dpopKeyAlias = keyInfo.alias
            AsymmetricKey.AnonymousSecureAreaBased(
                alias = keyInfo.alias,
                secureArea = secureArea,
                keyInfo = keyInfo
            )
        }
    }

    companion object Companion : JsonParsing("Openid4Vci") {
        private const val TAG = "OpenID4VCIProvisioningClient"

        private val stateLock = Mutex()
        private val states = mutableSetOf<String>()

        private suspend fun createUniqueStateValue(random: Random = Crypto.secureRandom): String {
            while (true) {
                val state = random.nextBytes(15).toBase64UrlBytes()
                stateLock.withLock {
                    if (states.add(state)) {
                        return state
                    }
                }
            }
        }

        private suspend fun releaseStateValue(state: String) {
            stateLock.withLock {
                states.remove(state)
            }
        }

        suspend fun getMetadata(
            issuerUrl: String,
            httpClient: HttpClient,
            clientPreferences: OpenID4VCIClientPreferences
        ): ProvisioningMetadata =
            IssuerConfiguration.get(
                url = issuerUrl,
                httpClient = httpClient,
                clientPreferences = clientPreferences
            ).provisioningMetadata

        suspend fun createFromOffer(
            offerUri: String,
            clientPreferences: OpenID4VCIClientPreferences,
            origin: String? = null,
            credentialId: String? = null,
        ): OpenID4VCIProvisioningClient {
            val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
            val parsedOffer = CredentialOffer.parseCredentialOffer(offerUri, httpClient)
            if (credentialId == null && parsedOffer.offeredConfigurationIds.size > 1) {
                Logger.w(
                    TAG,
                    "Credential offer names several configurations ${parsedOffer.offeredConfigurationIds}, " +
                        "none was selected, using '${parsedOffer.configurationId}'"
                )
            }
            val credentialOffer = credentialId?.let { parsedOffer.select(it) } ?: parsedOffer
            val secureArea = BackendEnvironment.getInterface(SecureAreaProvider::class)!!.get()
            return create(
                secureArea = secureArea,
                credentialOffer = credentialOffer,
                clientPreferences = clientPreferences,
                authorizationData = OpenID4VCIAuthorizationData(
                    issuerUri = credentialOffer.issuerUri,
                    configurationId = credentialOffer.configurationId,
                    authorizationServer = credentialOffer.authorizationServer,
                    secureAreaId = secureArea.identifier
                ),
                origin = origin,
                configurationSelectedByCaller = credentialId != null
            )
        }

        suspend fun createFromCredentialId(
            issuerUrl: String,
            credentialId: String,
            clientPreferences: OpenID4VCIClientPreferences,
        ): OpenID4VCIProvisioningClient {
            val credentialOffer = CredentialOffer.AuthorizationCode(
                issuerUri = issuerUrl,
                configurationId = credentialId,
                authorizationServer = null,
                issuerState = null
            )
            val secureArea = BackendEnvironment.getInterface(SecureAreaProvider::class)!!.get()
            return create(
                secureArea = secureArea,
                credentialOffer = credentialOffer,
                clientPreferences = clientPreferences,
                authorizationData = OpenID4VCIAuthorizationData(
                    issuerUri = credentialOffer.issuerUri,
                    configurationId = credentialOffer.configurationId,
                    authorizationServer = credentialOffer.authorizationServer,
                    secureAreaId = secureArea.identifier
                )
            )
        }

        suspend fun createFromAuthorizationData(
            authorizationData: DataItem,
            clientPreferences: OpenID4VCIClientPreferences,
        ): OpenID4VCIProvisioningClient {
            val data = OpenID4VCIAuthorizationData.fromDataItem(authorizationData)
            check(data.type == "openid4vci")
            val secureArea = BackendEnvironment.getInterface(SecureAreaProvider::class)!!.get()
            return create(
                secureArea = secureArea,
                credentialOffer = CredentialOffer.Grantless(
                    issuerUri = data.issuerUri,
                    configurationId = data.configurationId,
                    authorizationServer = data.authorizationServer
                ),
                clientPreferences = clientPreferences,
                authorizationData = data
            )
        }

        suspend fun cleanupAuthorizationData(
            authorizationData: DataItem,
            secureAreaRepository: SecureAreaRepository,
            storage: Storage
        ) {
            try {
                val data = OpenID4VCIAuthorizationData.fromDataItem(authorizationData)
                check(data.type == "openid4vci")
                val keys = buildSet {
                    // These may refer to the same key, don't delete it twice. (The second delete may
                    // appear to be a noop, but it is actually racy).
                    data.dpopKeyAlias?.let { add(it) }
                    data.walletAttestationKeyAlias?.let { add(it) }
                }
                if (keys.isNotEmpty()) {
                    val secureArea = secureAreaRepository.getImplementation(data.secureAreaId)!!
                    keys.forEach { secureArea.deleteKey(it) }
                }
            } catch (err: Exception) {
                if (err is CancellationException) throw err
                Logger.e(TAG, "Failed to clean up authorization data", err)
            }
        }

        private suspend fun create(
            secureArea: SecureArea,
            credentialOffer: CredentialOffer,
            clientPreferences: OpenID4VCIClientPreferences,
            authorizationData: OpenID4VCIAuthorizationData,
            origin: String? = null,
            configurationSelectedByCaller: Boolean = false,
        ): OpenID4VCIProvisioningClient {
            require(authorizationData.secureAreaId == secureArea.identifier)
            Logger.d(
                TAG,
                "Creating OpenID4VCIProvisioningClient: issuerUri='${credentialOffer.issuerUri}', " +
                    "configurationId='${credentialOffer.configurationId}'"
            )
            val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!
            // TODO: credentialIssuerMetadata and authorizationServerMetadata in CredentialOffer are
            //  out-of-spec extensions from unmerged OpenID4VCI PR #476
            //  (https://github.com/openid/OpenID4VCI/pull/476). Remove once standardized/no longer needed.
            val trustedIssuerMetadata = credentialOffer.credentialIssuerMetadata?.takeIf {
                val allowed = origin != null && originMatchesUrl(origin, credentialOffer.issuerUri)
                if (!allowed) {
                    Logger.w(
                        TAG,
                        "Ignoring inline credential_issuer_metadata for '${credentialOffer.issuerUri}': " +
                            "untrusted or mismatched origin '$origin'"
                    )
                }
                allowed
            }
            val issuerConfig = IssuerConfiguration.get(
                url = credentialOffer.issuerUri,
                httpClient = httpClient,
                clientPreferences = clientPreferences,
                credentialIssuerMetadata = trustedIssuerMetadata,
                selectedConfigurationId = credentialOffer.configurationId
            )
            if (!issuerConfig.credentialConfigurations.containsKey(credentialOffer.configurationId)) {
                throw IllegalStateException(
                    "Credential offer references unknown configurationId '${credentialOffer.configurationId}'"
                )
            }
            val offeredAuthServer = credentialOffer.authorizationServer
            if (offeredAuthServer != null && offeredAuthServer !in issuerConfig.authorizationServerUrls) {
                throw IllegalStateException(
                    "Credential offer: 'authorization_server' ($offeredAuthServer) is not in " +
                        "issuer metadata 'authorization_servers'"
                )
            }
            val authorizationServerUrl = offeredAuthServer ?: issuerConfig.authorizationServerUrls.first()
            val trustedAuthServerMetadata = credentialOffer.authorizationServerMetadata?.takeIf {
                val allowed = trustedIssuerMetadata != null &&
                    origin != null &&
                    originMatchesUrl(origin, authorizationServerUrl)
                if (!allowed) {
                    Logger.w(
                        TAG,
                        "Ignoring inline authorization_server_metadata for '$authorizationServerUrl': " +
                            "untrusted or mismatched origin '$origin'"
                    )
                }
                allowed
            }
            val authorizationConfiguration = AuthorizationConfiguration.get(
                url = authorizationServerUrl,
                clientPreferences = clientPreferences,
                authorizationServerMetadata = trustedAuthServerMetadata
            )
            return OpenID4VCIProvisioningClient(
                clientPreferences = clientPreferences,
                credentialOffer = credentialOffer,
                issuerConfiguration = issuerConfig,
                authorizationConfiguration = authorizationConfiguration,
                secureArea = secureArea,
                authorizationData = authorizationData,
                configurationSelectedByCaller = configurationSelectedByCaller
            )
        }
    }
}

internal fun originMatchesUrl(origin: String, url: String): Boolean {
    if (origin.contains('?') || origin.contains('#')) {
        return false
    }
    val originUrl = parseUrl(origin) ?: return false
    val targetUrl = parseUrl(url) ?: return false
    if (originUrl.protocol != URLProtocol.HTTPS) {
        return false
    }
    if (originUrl.protocol != targetUrl.protocol) {
        return false
    }
    if (originUrl.user != null || originUrl.password != null ||
        targetUrl.user != null || targetUrl.password != null
    ) {
        return false
    }
    if (originUrl.host.isEmpty() || targetUrl.host.isEmpty()) {
        return false
    }
    if ((originUrl.encodedPath.isNotEmpty() && originUrl.encodedPath != "/") ||
        originUrl.encodedQuery.isNotEmpty() ||
        originUrl.fragment.isNotEmpty()
    ) {
        return false
    }
    return originUrl.host.lowercase() == targetUrl.host.lowercase() &&
        originUrl.port == targetUrl.port
}