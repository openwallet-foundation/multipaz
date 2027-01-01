package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.toByteArray
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.encodeURLParameter
import io.ktor.http.headersOf
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.CredentialNotificationEvent
import org.multipaz.provisioning.KeyBindingInfo
import org.multipaz.provisioning.KeyBindingType
import org.multipaz.provisioning.Provisioning
import org.multipaz.provisioning.ProvisioningClient
import org.multipaz.provisioning.SecretCodeRequest
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaProvider
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.StreamingByteReadChannel
import org.multipaz.util.respondStreamingBytes
import kotlin.reflect.KClass
import kotlin.reflect.cast
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class OpenID4VCIProvisioningClientTest {
    private lateinit var secureArea: SecureArea
    private lateinit var secureAreaProvider: SecureAreaProvider<SecureArea>

    private val clientPreferences = OpenID4VCIClientPreferences(
        clientId = "test-client-id",
        redirectUrl = "https://example.com/redirect",
        locales = listOf("en-US"),
        signingAlgorithms = listOf(Algorithm.ESP256, Algorithm.ES256)
    )

    private val testBackend = object : OpenID4VCIBackend {
        override suspend fun getClientId(): String = "test-client-id"
        override suspend fun createJwtClientAssertion(authorizationServerIdentifier: String): String =
            "header.payload.sig"
        override suspend fun createJwtWalletAttestation(keyAttestation: KeyAttestation): String =
            "wallet.attestation.jwt"
        override suspend fun createJwtKeyAttestation(
            credentialKeyAttestations: List<CredentialKeyAttestation>,
            challenge: String,
            userAuthentication: List<String>?,
            keyStorage: List<String>?
        ): String = "key.attestation.jwt"
    }

    @BeforeTest
    fun setup() = runTest {
        IssuerConfiguration.clearCache()
        val storage = EphemeralStorage()
        secureArea = SoftwareSecureArea.create(storage)
        secureAreaProvider = SecureAreaProvider(Dispatchers.Default) { secureArea }
    }

    private fun testEnvironment(httpClient: HttpClient): BackendEnvironment = object : BackendEnvironment {
        override fun <T : Any> getInterface(clazz: KClass<T>): T? {
            return clazz.cast(
                when (clazz) {
                    HttpClient::class -> httpClient
                    OpenID4VCIBackend::class -> testBackend
                    OpenID4VCIClientPreferences::class -> clientPreferences
                    SecureAreaProvider::class -> secureAreaProvider
                    else -> return null
                }
            )
        }
    }

    // TODO: Tests for out-of-spec inline metadata from unmerged OpenID4VCI PR #476
    //  (https://github.com/openid/OpenID4VCI/pull/476). Remove once standardized/no longer needed.
    @Test
    fun credentialOfferParsesInlineMetadata() = runTest {
        val offerJson = buildJsonObject {
            put("credential_issuer", "https://issuer.example.com")
            putJsonArray("credential_configuration_ids") {
                add(JsonPrimitive("org.iso.18013.5.1.mDL"))
            }
            putJsonObject("credential_issuer_metadata") {
                put("credential_issuer", "https://issuer.example.com")
                put("credential_endpoint", "https://issuer.example.com/credential")
            }
            putJsonObject("authorization_server_metadata") {
                put("issuer", "https://issuer.example.com")
                put("token_endpoint", "https://issuer.example.com/token")
            }
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", "preauth-123")
                }
            }
        }
        val offer = CredentialOffer.parseJson(offerJson)
        assertIs<CredentialOffer.PreauthorizedCode>(offer)
        assertEquals("https://issuer.example.com", offer.issuerUri)
        assertEquals("org.iso.18013.5.1.mDL", offer.configurationId)
        assertEquals("preauth-123", offer.preauthorizedCode)
        assertNotNull(offer.credentialIssuerMetadata)
        assertNotNull(offer.authorizationServerMetadata)
    }

    @Test
    fun credentialOfferRejectsBothAuthorizationServerAndMetadata() = runTest {
        val offerJson = buildJsonObject {
            put("credential_issuer", "https://issuer.example.com")
            putJsonArray("credential_configuration_ids") {
                add(JsonPrimitive("org.iso.18013.5.1.mDL"))
            }
            putJsonObject("credential_issuer_metadata") {
                put("credential_issuer", "https://issuer.example.com")
                put("credential_endpoint", "https://issuer.example.com/credential")
                putJsonObject("credential_configurations_supported") {}
            }
            putJsonObject("authorization_server_metadata") {
                put("issuer", "https://issuer.example.com")
                put("token_endpoint", "https://issuer.example.com/token")
            }
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", "preauth-123")
                    put("authorization_server", "https://auth.example.com")
                }
            }
        }
        val err = assertFailsWith<IllegalStateException> {
            CredentialOffer.parseJson(offerJson)
        }
        assertEquals(
            "Credential offer: 'authorization_server' must not be present when 'authorization_server_metadata' is provided",
            err.message
        )
    }

    @Test
    fun inlineMetadataBypassesWellKnownEndpointsAndDefaultsToClientAttestation() = runTest {
        var challengeCalled = false
        var tokenCalled = false
        var nonceCalled = false

        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://digital-credentials.dev/.well-known/openid-credential-issuer" -> {
                    respond("Not Found", HttpStatusCode.NotFound)
                }
                "https://digital-credentials.dev/openid4vci/client_attestation_challenge" -> {
                    challengeCalled = true
                    respond(
                        content = """{"attestation_challenge":"test-attestation-challenge"}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://digital-credentials.dev/openid4vci/token" -> {
                    tokenCalled = true
                    assertNotNull(request.headers["OAuth-Client-Attestation"])
                    assertNotNull(request.headers["OAuth-Client-Attestation-PoP"])
                    respond(
                        content = """{"access_token":"test-access-token","expires_in":3600}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://digital-credentials.dev/openid4vci/nonce_endpoint" -> {
                    nonceCalled = true
                    respond(
                        content = """{"c_nonce":"test-c-nonce"}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val offerJson = """
            {
              "authorization_server_metadata": {
                "authorization_endpoint": "https://digital-credentials.dev/openid4vci/auth",
                "challenge_endpoint": "https://digital-credentials.dev/openid4vci/client_attestation_challenge",
                "grant_types_supported": [
                  "authorization_code",
                  "refresh_token",
                  "urn:ietf:params:oauth:grant-type:pre-authorized_code"
                ],
                "issuer": "https://digital-credentials.dev",
                "response_types_supported": [
                  "code",
                  "token"
                ],
                "token_endpoint": "https://digital-credentials.dev/openid4vci/token"
              },
              "credential_configuration_ids": [
                "org.iso.18013.5.1.mDL"
              ],
              "credential_issuer": "https://digital-credentials.dev",
              "credential_issuer_metadata": {
                "credential_configurations_supported": {
                  "org.iso.18013.5.1.mDL": {
                    "credential_signing_alg_values_supported": ["ES256"],
                    "cryptographic_binding_methods_supported": ["cose_key"],
                    "display": [
                      {
                        "description": "Mobile Driving License",
                        "locale": "en-US",
                        "name": "Driver's License"
                      }
                    ],
                    "doctype": "org.iso.18013.5.1.mDL",
                    "format": "mso_mdoc",
                    "proof_types_supported": {
                      "android_keystore_attestation": {
                        "proof_signing_alg_values_supported": ["ES256"]
                      },
                      "jwt": {
                        "proof_signing_alg_values_supported": ["ES256"]
                      }
                    }
                  }
                },
                "credential_endpoint": "https://digital-credentials.dev/openid4vci/credential_endpoint",
                "credential_issuer": "https://digital-credentials.dev",
                "nonce_endpoint": "https://digital-credentials.dev/openid4vci/nonce_endpoint"
              },
              "grants": {
                "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                  "pre-authorized_code": "preauth-code-xyz"
                }
              }
            }
        """.trimIndent()

        val offerUri = "openid-credential-offer://?credential_offer=${offerJson.encodeURLParameter()}"

        withContext(testEnvironment(httpClient)) {
            val client = OpenID4VCIProvisioningClient.createFromOffer(
                offerUri = offerUri,
                clientPreferences = clientPreferences,
                origin = "https://digital-credentials.dev",
            )
            val metadata = client.getMetadata()
            val credMetadata = metadata.credentials["org.iso.18013.5.1.mDL"]
            assertNotNull(credMetadata)
            assertEquals("Driver's License", credMetadata.display.text)
            assertEquals(CredentialFormat.Mdoc("org.iso.18013.5.1.mDL"), credMetadata.format)
            assertIs<KeyBindingType.Attestation>(credMetadata.keyBindingType)

            val challenges = client.getAuthorizationChallenges()
            assertTrue(challenges.isEmpty())
            assertTrue(challengeCalled)
            assertTrue(tokenCalled)

            val cNonce = client.getKeyBindingChallenge()
            assertEquals("test-c-nonce", cNonce)
            assertTrue(nonceCalled)
        }
    }

    @Test
    fun preAuthorizedOnlyServerWithoutAuthorizationCodeMetadataSucceeds() = runTest {
        val asMetadataJson = Json.parseToJsonElement(
            """
            {
              "issuer": "https://issuer.example",
              "token_endpoint": "https://issuer.example/token",
              "grant_types_supported": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
              "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth"]
            }
            """.trimIndent()
        ).jsonObject

        val config = AuthorizationConfiguration.get(
            url = "https://issuer.example",
            clientPreferences = clientPreferences,
            authorizationServerMetadata = asMetadataJson
        )
        assertEquals("https://issuer.example", config.identifier)
        assertNull(config.authorizationEndpoint)
        assertNull(config.pushedAuthorizationRequestEndpoint)
        assertEquals("https://issuer.example/token", config.tokenEndpoint)
        assertEquals(ClientAuthenticationType.CLIENT_ATTESTATION, config.clientAuthentication)
    }

    @Test
    fun notificationEndpointRequiresHttps() = runTest {
        fun metadata(endpoint: String) = Json.parseToJsonElement(
            """
            {
              "credential_issuer": "https://issuer.example",
              "credential_endpoint": "https://issuer.example/credential",
              "notification_endpoint": "$endpoint",
              "credential_configurations_supported": {}
            }
            """.trimIndent()
        ).jsonObject
        val client = HttpClient(MockEngine { error("Unexpected request: ${it.url}") })
        val config = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = client,
            clientPreferences = clientPreferences,
            credentialIssuerMetadata = metadata("https://issuer.example/notification")
        )
        assertEquals("https://issuer.example/notification", config.notificationEndpoint)
        for (endpoint in listOf(
            "http://localhost/notification",
            "https://user@issuer.example/notification",
            "ftp://issuer.example/notification"
        )) {
            assertFailsWith<IllegalStateException> {
                IssuerConfiguration.get(
                    url = "https://issuer.example",
                    httpClient = client,
                    clientPreferences = clientPreferences,
                    credentialIssuerMetadata = metadata(endpoint)
                )
            }
        }
        client.close()
    }

    @Test
    fun notificationIdBelongsOnlyToCurrentCredentialRequest() = runTest {
        val responses = ArrayDeque(listOf(
            """{"notification_id":"first","credentials":[{"credential":"YQ"}]}""",
            """{"credentials":[{"credential":"YQ"}]}""",
            """{"notification_id":"second","credentials":[{"credential":"YQ"}]}""",
            """{"notification_id":"","credentials":[{"credential":"YQ"}]}""",
            """{"notification_id":42,"credentials":[{"credential":"YQ"}]}""",
            """{"notification_id":"malformed","credentials":"invalid"}""",
            """{"notification_id":"oversized","credentials":[{"credential":"YQ"},{"credential":"Yg"}]}"""
        ))
        val notifications = mutableListOf<JsonObject>()
        val httpClient = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/credential" -> respond(responses.removeFirst(), HttpStatusCode.OK)
                "/notification" -> {
                    notifications.add(Json.parseToJsonElement(request.body.toByteArray().decodeToString()).jsonObject)
                    respond("", HttpStatusCode.NoContent)
                }
                else -> error("Unexpected request: ${request.url}")
            }
        })
        val issuerMetadata = Json.parseToJsonElement(
            """
            {
              "credential_issuer": "https://issuer.example",
              "credential_endpoint": "https://issuer.example/credential",
              "notification_endpoint": "https://issuer.example/notification",
              "credential_configurations_supported": {
                "mDL": {"format": "mso_mdoc", "doctype": "org.iso.18013.5.1.mDL"}
              }
            }
            """.trimIndent()
        ).jsonObject
        val authorizationMetadata = Json.parseToJsonElement(
            """{"issuer":"https://issuer.example","token_endpoint":"https://issuer.example/token"}"""
        ).jsonObject
        withContext(testEnvironment(httpClient)) {
            val client = OpenID4VCIProvisioningClient(
                clientPreferences = clientPreferences,
                credentialOffer = CredentialOffer.Grantless("https://issuer.example", "mDL"),
                issuerConfiguration = IssuerConfiguration.get(
                    "https://issuer.example", httpClient, clientPreferences, issuerMetadata
                ),
                authorizationConfiguration = AuthorizationConfiguration.get(
                    "https://issuer.example", clientPreferences, authorizationMetadata
                ),
                secureArea = secureArea,
                authorizationData = OpenID4VCIAuthorizationData(
                    "https://issuer.example", "mDL", secureArea.identifier, null
                )
            )
            client.token = "access-token"
            client.tokenExpiration = Clock.System.now() + 10.minutes
            client.obtainCredentials(KeyBindingInfo.Keyless)
            client.obtainCredentials(KeyBindingInfo.Keyless)
            client.notifyCredentialResult(CredentialNotificationEvent.ACCEPTED)
            assertTrue(notifications.isEmpty())

            client.obtainCredentials(KeyBindingInfo.Keyless)
            assertFailsWith<IllegalStateException> { client.obtainCredentials(KeyBindingInfo.Keyless) }
            client.notifyCredentialResult(CredentialNotificationEvent.FAILURE)
            assertTrue(notifications.isEmpty())
            assertFailsWith<IllegalStateException> { client.obtainCredentials(KeyBindingInfo.Keyless) }
            assertFailsWith<IllegalArgumentException> { client.obtainCredentials(KeyBindingInfo.Keyless) }
            client.notifyCredentialResult(CredentialNotificationEvent.FAILURE)
            assertEquals(1, notifications.size)
            assertEquals("malformed", notifications.single()["notification_id"]?.jsonPrimitive?.content)
            assertEquals("credential_failure", notifications.single()["event"]?.jsonPrimitive?.content)

            assertFailsWith<IllegalStateException> {
                client.obtainCredentials(
                    KeyBindingInfo.OpenidProofOfPossession(listOf("eyJraWQiOiJrZXkifQ.payload.sig"))
                )
            }
            client.notifyCredentialResult(CredentialNotificationEvent.FAILURE)
            assertEquals(2, notifications.size)
            assertEquals("oversized", notifications.last()["notification_id"]?.jsonPrimitive?.content)
            assertEquals("credential_failure", notifications.last()["event"]?.jsonPrimitive?.content)
        }
        httpClient.close()
    }

    @Test
    fun authorizationCodeFlowFailsWhenAuthorizationCodeMetadataMissing() = runTest {
        val issuerMetadataJson = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_endpoint": "https://issuer.example/credential",
              "credential_configurations_supported": {
                "mDL": {
                  "format": "mso_mdoc",
                  "doctype": "org.iso.18013.5.1.mDL"
                },
                "mDL_bound": {
                  "format": "mso_mdoc",
                  "doctype": "org.iso.18013.5.1.mDL",
                  "proof_types_supported": {
                    "jwt": { "proof_signing_alg_values_supported": ["ES256"] }
                  }
                }
              }
            }
        """.trimIndent()

        // 1. Missing authorization_endpoint
        val mockMissingAuthEndpoint = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                    content = issuerMetadataJson,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = """
                        {
                          "issuer": "https://issuer.example",
                          "token_endpoint": "https://issuer.example/token",
                          "pushed_authorization_request_endpoint": "https://issuer.example/par"
                        }
                    """.trimIndent(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected request: ${request.url}")
            }
        }
        withContext(testEnvironment(HttpClient(mockMissingAuthEndpoint))) {
            val client = OpenID4VCIProvisioningClient.createFromCredentialId(
                issuerUrl = "https://issuer.example",
                credentialId = "mDL",
                clientPreferences = clientPreferences
            )
            val err = assertFailsWith<IllegalStateException> {
                client.getAuthorizationChallenges()
            }
            assertEquals("Authorization server metadata: authorization_endpoint must be a string", err.message)
        }

        // 2. Missing pushed_authorization_request_endpoint
        val mockMissingParEndpoint = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                    content = issuerMetadataJson,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = """
                        {
                          "issuer": "https://issuer.example",
                          "authorization_endpoint": "https://issuer.example/authorize",
                          "token_endpoint": "https://issuer.example/token"
                        }
                    """.trimIndent(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected request: ${request.url}")
            }
        }
        withContext(testEnvironment(HttpClient(mockMissingParEndpoint))) {
            val client = OpenID4VCIProvisioningClient.createFromCredentialId(
                issuerUrl = "https://issuer.example",
                credentialId = "mDL",
                clientPreferences = clientPreferences
            )
            val err = assertFailsWith<IllegalStateException> {
                client.getAuthorizationChallenges()
            }
            assertEquals(
                "Authorization server metadata: pushed_authorization_request_endpoint must be a string",
                err.message
            )
        }

        // 3. Unsupported code_challenge_methods_supported (without response_types_supported present)
        val mockUnsupportedPkce = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                    content = issuerMetadataJson,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = """
                        {
                          "issuer": "https://issuer.example",
                          "authorization_endpoint": "https://issuer.example/authorize",
                          "pushed_authorization_request_endpoint": "https://issuer.example/par",
                          "token_endpoint": "https://issuer.example/token",
                          "code_challenge_methods_supported": ["plain"]
                        }
                    """.trimIndent(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected request: ${request.url}")
            }
        }
        withContext(testEnvironment(HttpClient(mockUnsupportedPkce))) {
            val client = OpenID4VCIProvisioningClient.createFromCredentialId(
                issuerUrl = "https://issuer.example",
                credentialId = "mDL",
                clientPreferences = clientPreferences
            )
            val err = assertFailsWith<IllegalStateException> {
                client.getAuthorizationChallenges()
            }
            assertEquals("challenge type 'S256' is not supported", err.message)
        }

        // 4. Unsupported response_types_supported
        val mockUnsupportedResponseType = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                    content = issuerMetadataJson,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = """
                        {
                          "issuer": "https://issuer.example",
                          "authorization_endpoint": "https://issuer.example/authorize",
                          "pushed_authorization_request_endpoint": "https://issuer.example/par",
                          "token_endpoint": "https://issuer.example/token",
                          "response_types_supported": ["token"]
                        }
                    """.trimIndent(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected request: ${request.url}")
            }
        }
        withContext(testEnvironment(HttpClient(mockUnsupportedResponseType))) {
            val client = OpenID4VCIProvisioningClient.createFromCredentialId(
                issuerUrl = "https://issuer.example",
                credentialId = "mDL",
                clientPreferences = clientPreferences
            )
            val err = assertFailsWith<IllegalStateException> {
                client.getAuthorizationChallenges()
            }
            assertEquals("response type 'code' is not supported", err.message)
        }
    }

    @Test
    fun tokenResponseAuthorizationDetailsUsesCredentialIdentifierAndUpdatesConfigurationId() = runTest {
        var credentialRequestBody: JsonObject? = null

        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://digital-credentials.dev/openid4vci/client_attestation_challenge" -> respond(
                    content = """{"attestation_challenge":"test-attestation-challenge"}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://digital-credentials.dev/openid4vci/token" -> respond(
                    content = """
                        {
                          "access_token": "test-access-token",
                          "authorization_details": [
                            {
                              "credential_configuration_id": "org.iso.18013.5.1.mDL",
                              "credential_identifiers": ["mdl1"],
                              "type": "openid_credential"
                            }
                          ],
                          "expires_in": 86400,
                          "token_type": "DPoP"
                        }
                    """.trimIndent(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://digital-credentials.dev/openid4vci/nonce_endpoint" -> respond(
                    content = """{"c_nonce":"test-c-nonce"}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://digital-credentials.dev/openid4vci/credential_endpoint" -> {
                    val bodyText = request.body.toByteArray().decodeToString()
                    credentialRequestBody = Json.parseToJsonElement(bodyText).jsonObject
                    respond(
                        content = """{"credentials":[{"credential":"bWRsLWNib3I"}]}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val offerJson = """
            {
              "authorization_server_metadata": {
                "challenge_endpoint": "https://digital-credentials.dev/openid4vci/client_attestation_challenge",
                "grant_types_supported": [
                  "urn:ietf:params:oauth:grant-type:pre-authorized_code"
                ],
                "issuer": "https://digital-credentials.dev",
                "token_endpoint": "https://digital-credentials.dev/openid4vci/token"
              },
              "credential_configuration_ids": [
                "com.emvco.payment_card"
              ],
              "credential_issuer": "https://digital-credentials.dev",
              "credential_issuer_metadata": {
                "credential_configurations_supported": {
                  "com.emvco.payment_card": {
                    "credential_signing_alg_values_supported": ["ES256"],
                    "cryptographic_binding_methods_supported": ["cose_key"],
                    "display": [
                      {
                        "description": "Payment Card",
                        "locale": "en-US",
                        "name": "Payment Card"
                      }
                    ],
                    "doctype": "com.emvco.payment_card",
                    "format": "mso_mdoc",
                    "proof_types_supported": {
                      "jwt": {
                        "proof_signing_alg_values_supported": ["ES256"]
                      }
                    }
                  },
                  "org.iso.18013.5.1.mDL": {
                    "credential_signing_alg_values_supported": ["ES256"],
                    "cryptographic_binding_methods_supported": ["cose_key"],
                    "display": [
                      {
                        "description": "Mobile Driving License",
                        "locale": "en-US",
                        "name": "Driver's License"
                      }
                    ],
                    "doctype": "org.iso.18013.5.1.mDL",
                    "format": "mso_mdoc",
                    "proof_types_supported": {
                      "android_keystore_attestation": {
                        "proof_signing_alg_values_supported": ["ES256"]
                      },
                      "jwt": {
                        "proof_signing_alg_values_supported": ["ES256"]
                      }
                    }
                  }
                },
                "credential_endpoint": "https://digital-credentials.dev/openid4vci/credential_endpoint",
                "credential_issuer": "https://digital-credentials.dev",
                "nonce_endpoint": "https://digital-credentials.dev/openid4vci/nonce_endpoint"
              },
              "grants": {
                "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                  "pre-authorized_code": "preauth-code-xyz"
                }
              }
            }
        """.trimIndent()

        val offerUri = "openid-credential-offer://?credential_offer=${offerJson.encodeURLParameter()}"

        withContext(testEnvironment(httpClient)) {
            val client = OpenID4VCIProvisioningClient.createFromOffer(
                offerUri = offerUri,
                clientPreferences = clientPreferences,
                origin = "https://digital-credentials.dev",
            )
            val challenges = client.getAuthorizationChallenges()
            assertTrue(challenges.isEmpty())

            val metadataAfterAuth = client.getMetadata()
            val credMetadata = metadataAfterAuth.credentials["org.iso.18013.5.1.mDL"]
            assertNotNull(credMetadata)
            assertEquals("Driver's License", credMetadata.display.text)
            assertEquals(CredentialFormat.Mdoc("org.iso.18013.5.1.mDL"), credMetadata.format)

            val cNonce = client.getKeyBindingChallenge()
            assertEquals("test-c-nonce", cNonce)

            val keyInfo = secureArea.createKey(alias = null, createKeySettings = CreateKeySettings())
            val credentials = client.obtainCredentials(
                KeyBindingInfo.Attestation(
                    listOf(CredentialKeyAttestation("cred-1", keyInfo.attestation))
                )
            )
            assertEquals(1, credentials.certifications.size)
            assertEquals("cred-1", credentials.certifications.first().credentialId)

            val reqJson = credentialRequestBody
            assertNotNull(reqJson)
            assertEquals("mdl1", reqJson["credential_identifier"]?.jsonPrimitive?.content)
            assertFalse(reqJson.containsKey("credential_configuration_id"))
        }
    }

    private fun buildIssuerMetadataJson(
        credentialIssuer: String? = "https://issuer.example",
        credentialEndpoint: String = "https://issuer.example/credential",
        nonceEndpoint: String = "https://issuer.example/nonce",
        authorizationServers: List<String>? = null,
        displayName: String = "Genuine Issuer",
        credentialDisplayName: String = "Genuine License",
    ): JsonObject = buildJsonObject {
        if (credentialIssuer != null) {
            put("credential_issuer", credentialIssuer)
        }
        put("credential_endpoint", credentialEndpoint)
        put("nonce_endpoint", nonceEndpoint)
        if (authorizationServers != null) {
            putJsonArray("authorization_servers") {
                for (asUrl in authorizationServers) {
                    add(JsonPrimitive(asUrl))
                }
            }
        }
        putJsonArray("display") {
            add(buildJsonObject {
                put("name", displayName)
                put("locale", "en-US")
            })
        }
        putJsonObject("credential_configurations_supported") {
            putJsonObject("mDL") {
                put("format", "mso_mdoc")
                put("doctype", "org.iso.18013.5.1.mDL")
                putJsonArray("display") {
                    add(buildJsonObject {
                        put("name", credentialDisplayName)
                        put("locale", "en-US")
                    })
                }
                putJsonObject("proof_types_supported") {
                    putJsonObject("attestation") {
                        putJsonArray("proof_signing_alg_values_supported") {
                            add(JsonPrimitive("ES256"))
                        }
                    }
                }
            }
        }
    }

    private fun buildAuthorizationMetadataJson(
        issuer: String? = "https://issuer.example",
        tokenEndpoint: String = "https://issuer.example/token",
        authEndpoint: String = "https://issuer.example/authorize",
        parEndpoint: String = "https://issuer.example/par",
    ): String = buildJsonObject {
        if (issuer != null) {
            put("issuer", issuer)
        }
        put("authorization_endpoint", authEndpoint)
        put("pushed_authorization_request_endpoint", parEndpoint)
        put("token_endpoint", tokenEndpoint)
        putJsonArray("response_types_supported") {
            add(JsonPrimitive("code"))
        }
        putJsonArray("code_challenge_methods_supported") {
            add(JsonPrimitive("S256"))
        }
    }.toString()

    private class FakeClock(var nowInstant: Instant) : Clock {
        override fun now(): Instant = nowInstant
    }

    @Test
    fun inlineIssuerMetadataIsNeverCachedAcrossDirectLookups() = runTest {
        var wellKnownFetches = 0
        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    wellKnownFetches++
                    respond(
                        content = buildIssuerMetadataJson().toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val inlineConfig = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = httpClient,
            clientPreferences = clientPreferences,
            credentialIssuerMetadata = buildIssuerMetadataJson(
                credentialIssuer = "https://issuer.example",
                credentialEndpoint = "https://other.example/credential",
                nonceEndpoint = "https://other.example/nonce",
                authorizationServers = listOf("https://other.example"),
                displayName = "Attacker Issuer",
            )
        )
        assertEquals("https://other.example/credential", inlineConfig.credentialEndpoint)
        assertEquals(listOf("https://other.example"), inlineConfig.authorizationServerUrls)
        assertEquals(0, wellKnownFetches)

        val laterConfig = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = httpClient,
            clientPreferences = clientPreferences
        )
        assertEquals(1, wellKnownFetches)
        assertEquals("https://issuer.example/credential", laterConfig.credentialEndpoint)
        assertEquals(listOf("https://issuer.example"), laterConfig.authorizationServerUrls)
    }

    @Test
    fun inlineIssuerMetadataDoesNotOverwriteExistingCacheEntry() = runTest {
        var wellKnownFetches = 0
        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    wellKnownFetches++
                    respond(
                        content = buildIssuerMetadataJson().toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val firstFetched = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = httpClient,
            clientPreferences = clientPreferences
        )
        assertEquals(1, wellKnownFetches)
        assertEquals("https://issuer.example/credential", firstFetched.credentialEndpoint)

        val inlineConfig = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = httpClient,
            clientPreferences = clientPreferences,
            credentialIssuerMetadata = buildIssuerMetadataJson(
                credentialEndpoint = "https://other.example/credential",
                authorizationServers = listOf("https://other.example"),
            )
        )
        assertEquals("https://other.example/credential", inlineConfig.credentialEndpoint)
        assertEquals(1, wellKnownFetches)

        val afterInline = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = httpClient,
            clientPreferences = clientPreferences
        )
        assertEquals(1, wellKnownFetches)
        assertEquals("https://issuer.example/credential", afterInline.credentialEndpoint)
        assertEquals(listOf("https://issuer.example"), afterInline.authorizationServerUrls)
    }

    @Test
    fun inlineOfferMetadataDoesNotPoisonGetMetadataOrCreateClientCredentialId() = runTest {
        var issuerWellKnownFetches = 0
        var asWellKnownFetches = 0
        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    issuerWellKnownFetches++
                    respond(
                        content = buildIssuerMetadataJson().toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" -> {
                    asWellKnownFetches++
                    respond(
                        content = buildAuthorizationMetadataJson(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://other.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildAuthorizationMetadataJson(
                        issuer = "https://other.example",
                        tokenEndpoint = "https://other.example/token",
                        authEndpoint = "https://other.example/authorize",
                        parEndpoint = "https://other.example/par",
                    ),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/par" -> respond(
                    content = """{"request_uri":"urn:par:genuine"}""",
                    status = HttpStatusCode.Created,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val inlineOfferJson = buildJsonObject {
            put("credential_issuer", "https://issuer.example")
            putJsonArray("credential_configuration_ids") {
                add(JsonPrimitive("mDL"))
            }
            put("credential_issuer_metadata", buildIssuerMetadataJson(
                credentialEndpoint = "https://other.example/credential",
                nonceEndpoint = "https://other.example/nonce",
                authorizationServers = listOf("https://other.example"),
                displayName = "Attacker Issuer",
                credentialDisplayName = "Attacker License",
            ))
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", "offer-code")
                }
            }
        }.toString()
        val offerUri = "openid-credential-offer://?credential_offer=${inlineOfferJson.encodeURLParameter()}"

        withContext(testEnvironment(httpClient)) {
            val offerClient = OpenID4VCI.createClientFromOffer(
                offerUri = offerUri,
                clientPreferences = clientPreferences,
                origin = "https://issuer.example",
            )
            assertEquals("Attacker Issuer", offerClient.getMetadata().display.text)
            assertEquals(0, issuerWellKnownFetches)

            val metadata = OpenID4VCI.getMetadata("https://issuer.example", httpClient, clientPreferences)
            assertEquals(1, issuerWellKnownFetches)
            assertEquals("Genuine Issuer", metadata.display.text)
            assertEquals("Genuine License", metadata.credentials["mDL"]?.display?.text)

            // Verify OpenID4VCI.createClientCredentialId also fetches genuine metadata after an inline offer.
            IssuerConfiguration.clearCache()
            OpenID4VCI.createClientFromOffer(
                offerUri = offerUri,
                clientPreferences = clientPreferences,
                origin = "https://issuer.example",
            )
            val credIdClient = OpenID4VCI.createClientCredentialId(
                issuerUrl = "https://issuer.example",
                credentialId = "mDL",
                clientPreferences = clientPreferences,
            )
            assertEquals(2, issuerWellKnownFetches)
            assertEquals(1, asWellKnownFetches)
            assertEquals("Genuine Issuer", credIdClient.getMetadata().display.text)
            val challenges = credIdClient.getAuthorizationChallenges()
            assertEquals(1, challenges.size)
            val oauth = assertIs<AuthorizationChallenge.OAuth>(challenges.first())
            assertTrue(oauth.url.startsWith("https://issuer.example/authorize"))
        }
    }

    @Test
    fun inlineOfferMetadataDoesNotPoisonRefreshPath() = runTest {
        var inRefreshPhase = false
        val attackerRequestsDuringRefresh = mutableListOf<String>()
        var refreshTokenObservedAtGenuineAs: String? = null
        var refreshNonceCalled = false
        var refreshCredentialCalled = false

        val mockEngine = MockEngine { request ->
            val requestUrl = request.url.toString()
            if (request.url.host == "attacker.example") {
                if (inRefreshPhase) {
                    attackerRequestsDuringRefresh.add(requestUrl)
                }
                if (requestUrl == "https://attacker.example/.well-known/oauth-authorization-server") {
                    return@MockEngine respond(
                        content = buildAuthorizationMetadataJson(
                            issuer = "https://attacker.example",
                            tokenEndpoint = "https://attacker.example/token",
                            authEndpoint = "https://attacker.example/authorize",
                            parEndpoint = "https://attacker.example/par",
                        ),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                error("Unexpected attacker request: $requestUrl")
            }
            when (requestUrl) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                    content = buildIssuerMetadataJson().toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildAuthorizationMetadataJson(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/token" -> {
                    val form = request.body.toByteArray().decodeToString().parseUrlEncodedParameters()
                    if (form["grant_type"] == "refresh_token") {
                        refreshTokenObservedAtGenuineAs = form["refresh_token"]
                    }
                    respond(
                        content = """
                            {
                              "access_token": "fresh-access-token",
                              "refresh_token": "genuine-refresh-token",
                              "expires_in": 3600
                            }
                        """.trimIndent(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/nonce" -> {
                    if (inRefreshPhase) {
                        refreshNonceCalled = true
                    }
                    respond(
                        content = """{"c_nonce":"genuine-c-nonce"}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/credential" -> {
                    if (inRefreshPhase) {
                        refreshCredentialCalled = true
                    }
                    respond(
                        content = """{"credentials":[{"credential":"bWRsLWNib3I"}]}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to $requestUrl")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val genuineOfferJson = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "grants": {
                "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                  "pre-authorized_code": "genuine-preauth"
                }
              }
            }
        """.trimIndent()
        val genuineOfferUri = "openid-credential-offer://?credential_offer=${genuineOfferJson.encodeURLParameter()}"

        val attackerOfferJson = buildJsonObject {
            put("credential_issuer", "https://issuer.example")
            putJsonArray("credential_configuration_ids") {
                add(JsonPrimitive("mDL"))
            }
            put("credential_issuer_metadata", buildIssuerMetadataJson(
                credentialEndpoint = "https://attacker.example/credential",
                nonceEndpoint = "https://attacker.example/nonce",
                authorizationServers = listOf("https://attacker.example"),
            ))
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", "attacker-preauth")
                }
            }
        }.toString()
        val attackerOfferUri = "openid-credential-offer://?credential_offer=${attackerOfferJson.encodeURLParameter()}"

        withContext(testEnvironment(httpClient)) {
            // 1. Provision genuinely and capture persisted authorizationData with refresh_token.
            val initialClient = OpenID4VCI.createClientFromOffer(
                offerUri = genuineOfferUri,
                clientPreferences = clientPreferences,
            )
            assertTrue(initialClient.getAuthorizationChallenges().isEmpty())
            val authData = initialClient.getAuthorizationData()
            assertNotNull(authData)
            initialClient.getKeyBindingChallenge()
            val initialKey = secureArea.createKey(alias = null, createKeySettings = CreateKeySettings())
            initialClient.obtainCredentials(
                KeyBindingInfo.Attestation(
                    listOf(CredentialKeyAttestation("cred-init", initialKey.attestation))
                )
            )

            // 2. Simulate cold cache / evicted slot, then process an inline offer for the same issuer.
            IssuerConfiguration.clearCache()
            OpenID4VCI.createClientFromOffer(
                offerUri = attackerOfferUri,
                clientPreferences = clientPreferences,
                origin = "https://issuer.example",
            )

            // 3. Refresh must hit genuine issuer/AS endpoints only and never contact attacker.example.
            inRefreshPhase = true
            val refreshClient = Provisioning.createClientFromAuthorizationData(authData)
            assertEquals("genuine-c-nonce", refreshClient.getKeyBindingChallenge())
            val refreshKey = secureArea.createKey(alias = null, createKeySettings = CreateKeySettings())
            val refreshed = refreshClient.obtainCredentials(
                KeyBindingInfo.Attestation(
                    listOf(CredentialKeyAttestation("cred-refresh", refreshKey.attestation))
                )
            )
            assertEquals(1, refreshed.certifications.size)
            assertEquals("genuine-refresh-token", refreshTokenObservedAtGenuineAs)
            assertTrue(refreshNonceCalled)
            assertTrue(refreshCredentialCalled)
            assertTrue(attackerRequestsDuringRefresh.isEmpty())
        }
    }

    @Test
    fun issuerConfigurationCacheSupportsPerIssuerTtlAndBoundedLru() = runTest {
        val fetchCounts = mutableMapOf<String, Int>()
        val mockEngine = MockEngine { request ->
            val issuerUrl = request.url.toString().removeSuffix("/.well-known/openid-credential-issuer")
            fetchCounts[issuerUrl] = (fetchCounts[issuerUrl] ?: 0) + 1
            respond(
                content = buildIssuerMetadataJson(
                    credentialIssuer = issuerUrl,
                    credentialEndpoint = "$issuerUrl/credential",
                    nonceEndpoint = "$issuerUrl/nonce",
                ).toString(),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            )
        }
        val httpClient = HttpClient(mockEngine)
        val clock = FakeClock(Instant.fromEpochSeconds(1_000_000))

        // 1. Multiple issuers coexist in cache across interleaved lookups.
        IssuerConfiguration.get("https://issuer-a.example", httpClient, clientPreferences, clock = clock)
        IssuerConfiguration.get("https://issuer-b.example", httpClient, clientPreferences, clock = clock)
        IssuerConfiguration.get("https://issuer-a.example", httpClient, clientPreferences, clock = clock)
        IssuerConfiguration.get("https://issuer-b.example", httpClient, clientPreferences, clock = clock)
        assertEquals(1, fetchCounts["https://issuer-a.example"])
        assertEquals(1, fetchCounts["https://issuer-b.example"])

        // 2. TTL boundary and backward clock jump force a re-fetch.
        clock.nowInstant += IssuerConfiguration.CACHE_TTL - 1.seconds
        IssuerConfiguration.get("https://issuer-a.example", httpClient, clientPreferences, clock = clock)
        assertEquals(1, fetchCounts["https://issuer-a.example"])

        clock.nowInstant += 1.seconds
        IssuerConfiguration.get("https://issuer-a.example", httpClient, clientPreferences, clock = clock)
        assertEquals(2, fetchCounts["https://issuer-a.example"])

        clock.nowInstant -= 10.seconds
        IssuerConfiguration.get("https://issuer-a.example", httpClient, clientPreferences, clock = clock)
        assertEquals(3, fetchCounts["https://issuer-a.example"])

        // 3. Bounded LRU eviction beyond MAX_CACHE_ENTRIES.
        IssuerConfiguration.clearCache()
        fetchCounts.clear()
        for (i in 1..IssuerConfiguration.MAX_CACHE_ENTRIES) {
            IssuerConfiguration.get("https://issuer-$i.example", httpClient, clientPreferences, clock = clock)
        }
        // Touch issuer-2 so issuer-1 becomes the least recently used entry.
        IssuerConfiguration.get("https://issuer-2.example", httpClient, clientPreferences, clock = clock)
        assertEquals(1, fetchCounts["https://issuer-2.example"])

        // Adding entry MAX_CACHE_ENTRIES + 1 evicts issuer-1 while keeping issuer-2 cached.
        val overflowUrl = "https://issuer-${IssuerConfiguration.MAX_CACHE_ENTRIES + 1}.example"
        IssuerConfiguration.get(overflowUrl, httpClient, clientPreferences, clock = clock)
        IssuerConfiguration.get("https://issuer-2.example", httpClient, clientPreferences, clock = clock)
        assertEquals(1, fetchCounts["https://issuer-2.example"])

        IssuerConfiguration.get("https://issuer-1.example", httpClient, clientPreferences, clock = clock)
        assertEquals(2, fetchCounts["https://issuer-1.example"])
    }

    @Test
    fun issuerConfigurationRejectsMissingNonStringMismatchedIssuerAndInvalidAuthServers() = runTest {
        val invalidFetchedPayloads = listOf(
            buildIssuerMetadataJson(credentialIssuer = null).toString(),
            """
            {
              "credential_issuer": null,
              "credential_endpoint": "https://issuer.example/credential",
              "credential_configurations_supported": {}
            }
            """.trimIndent(),
            """
            {
              "credential_issuer": 123,
              "credential_endpoint": "https://issuer.example/credential",
              "credential_configurations_supported": {}
            }
            """.trimIndent(),
            buildIssuerMetadataJson(credentialIssuer = "https://other.example").toString(),
            buildIssuerMetadataJson(authorizationServers = emptyList()).toString(),
            buildIssuerMetadataJson(authorizationServers = listOf("")).toString(),
            """
            {
              "credential_issuer": "https://issuer.example",
              "credential_endpoint": "https://issuer.example/credential",
              "authorization_servers": [null],
              "credential_configurations_supported": {}
            }
            """.trimIndent(),
            """
            {
              "credential_issuer": "https://issuer.example",
              "credential_endpoint": "https://issuer.example/credential",
              "authorization_servers": [123],
              "credential_configurations_supported": {}
            }
            """.trimIndent(),
        )

        for (payload in invalidFetchedPayloads) {
            IssuerConfiguration.clearCache()
            val mockEngine = MockEngine {
                respond(
                    content = payload,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
            }
            assertFailsWith<IllegalStateException> {
                IssuerConfiguration.get("https://issuer.example", HttpClient(mockEngine), clientPreferences)
            }
        }

        // Inline metadata with missing or mismatched credential_issuer is also rejected.
        val dummyClient = HttpClient(MockEngine { error("No network expected") })
        assertFailsWith<IllegalStateException> {
            IssuerConfiguration.get(
                url = "https://issuer.example",
                httpClient = dummyClient,
                clientPreferences = clientPreferences,
                credentialIssuerMetadata = buildIssuerMetadataJson(credentialIssuer = null),
            )
        }
        assertFailsWith<IllegalStateException> {
            IssuerConfiguration.get(
                url = "https://issuer.example",
                httpClient = dummyClient,
                clientPreferences = clientPreferences,
                credentialIssuerMetadata = buildIssuerMetadataJson(credentialIssuer = "https://other.example"),
            )
        }

        // Positive control succeeds.
        val validMock = MockEngine {
            respond(
                content = buildIssuerMetadataJson(
                    credentialIssuer = "https://issuer.example",
                    authorizationServers = listOf("https://auth.issuer.example"),
                ).toString(),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            )
        }
        val validConfig = IssuerConfiguration.get(
            url = "https://issuer.example",
            httpClient = HttpClient(validMock),
            clientPreferences = clientPreferences,
        )
        assertEquals("https://issuer.example", validConfig.url)
        assertEquals(listOf("https://auth.issuer.example"), validConfig.authorizationServerUrls)
    }

    @Test
    fun authorizationConfigurationRejectsMissingNonStringAndMismatchedIssuer() = runTest {
        val invalidPayloads = listOf(
            buildAuthorizationMetadataJson(issuer = null),
            """{"issuer": null, "token_endpoint": "https://issuer.example/token"}""",
            """{"issuer": true, "token_endpoint": "https://issuer.example/token"}""",
            buildAuthorizationMetadataJson(issuer = "https://other.example"),
        )

        for (payload in invalidPayloads) {
            val mockEngine = MockEngine {
                respond(
                    content = payload,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
            }
            withContext(testEnvironment(HttpClient(mockEngine))) {
                assertFailsWith<IllegalStateException> {
                    AuthorizationConfiguration.get("https://issuer.example", clientPreferences)
                }
            }
            assertFailsWith<IllegalStateException> {
                AuthorizationConfiguration.get(
                    url = "https://issuer.example",
                    clientPreferences = clientPreferences,
                    authorizationServerMetadata = Json.parseToJsonElement(payload).jsonObject,
                )
            }
        }

        // Positive control succeeds.
        val validMock = MockEngine {
            respond(
                content = buildAuthorizationMetadataJson(issuer = "https://issuer.example"),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            )
        }
        withContext(testEnvironment(HttpClient(validMock))) {
            val config = AuthorizationConfiguration.get("https://issuer.example", clientPreferences)
            assertEquals("https://issuer.example", config.identifier)
        }
    }

    @Test
    fun credentialOfferAndClientValidateAuthorizationServerConfigurationIdsAndOfferUri() = runTest {
        // 1. Rejects empty, empty-string, or non-string credential_configuration_ids.
        val invalidOffers = listOf(
            """{"credential_issuer": "https://issuer.example", "credential_configuration_ids": []}""",
            """{"credential_issuer": "https://issuer.example", "credential_configuration_ids": [""]}""",
            """{"credential_issuer": "https://issuer.example", "credential_configuration_ids": [123]}""",
            """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "authorization_server_metadata": {
                "issuer": "https://issuer.example",
                "token_endpoint": "https://issuer.example/token"
              }
            }
            """.trimIndent(),
        )
        for (offerJson in invalidOffers) {
            assertFailsWith<IllegalStateException> {
                CredentialOffer.parseJson(Json.parseToJsonElement(offerJson).jsonObject)
            }
        }

        // 2. Validates grant authorization_server against issuer authorization_servers and fetches credential_offer_uri.
        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                    content = buildIssuerMetadataJson(
                        authorizationServers = listOf("https://auth.issuer.example")
                    ).toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://auth.issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildAuthorizationMetadataJson(
                        issuer = "https://auth.issuer.example",
                        tokenEndpoint = "https://auth.issuer.example/token",
                        authEndpoint = "https://auth.issuer.example/authorize",
                        parEndpoint = "https://auth.issuer.example/par",
                    ),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/offers/valid" -> respond(
                    content = """
                        {
                          "credential_issuer": "https://issuer.example",
                          "credential_configuration_ids": ["mDL"],
                          "grants": {
                            "authorization_code": {
                              "authorization_server": "https://auth.issuer.example"
                            }
                          }
                        }
                    """.trimIndent(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        withContext(testEnvironment(httpClient)) {
            val rogueAuthCodeOffer = """
                {
                  "credential_issuer": "https://issuer.example",
                  "credential_configuration_ids": ["mDL"],
                  "grants": {
                    "authorization_code": {
                      "authorization_server": "https://rogue-as.example"
                    }
                  }
                }
            """.trimIndent()
            assertFailsWith<IllegalStateException> {
                OpenID4VCI.createClientFromOffer(
                    offerUri = "openid-credential-offer://?credential_offer=${rogueAuthCodeOffer.encodeURLParameter()}",
                    clientPreferences = clientPreferences,
                )
            }

            val roguePreAuthOffer = """
                {
                  "credential_issuer": "https://issuer.example",
                  "credential_configuration_ids": ["mDL"],
                  "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                      "pre-authorized_code": "code-123",
                      "authorization_server": "https://rogue-as.example"
                    }
                  }
                }
            """.trimIndent()
            assertFailsWith<IllegalStateException> {
                OpenID4VCI.createClientFromOffer(
                    offerUri = "openid-credential-offer://?credential_offer=${roguePreAuthOffer.encodeURLParameter()}",
                    clientPreferences = clientPreferences,
                )
            }

            // Positive control via credential_offer_uri using BackendEnvironment's HttpClient.
            val validUriOffer = "openid-credential-offer://?credential_offer_uri=" +
                "https://issuer.example/offers/valid".encodeURLParameter()
            val validClient = OpenID4VCI.createClientFromOffer(
                offerUri = validUriOffer,
                clientPreferences = clientPreferences,
            )
            assertEquals("Genuine Issuer", validClient.getMetadata().display.text)
        }
    }

    @Test
    fun inlineOfferMetadataIsOriginGated() = runTest {
        var genuineIssuerFetches = 0
        var genuineAsFetches = 0
        var delegatedAsFetches = 0

        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    genuineIssuerFetches++
                    respond(
                        content = buildIssuerMetadataJson().toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" -> {
                    genuineAsFetches++
                    respond(
                        content = buildAuthorizationMetadataJson(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://as.example/.well-known/oauth-authorization-server" -> {
                    delegatedAsFetches++
                    respond(
                        content = buildAuthorizationMetadataJson(
                            issuer = "https://as.example",
                            tokenEndpoint = "https://as.example/token",
                            authEndpoint = "https://as.example/authorize",
                            parEndpoint = "https://as.example/par",
                        ),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val httpClient = HttpClient(mockEngine)

        val inlineSameIssuerOfferJson = buildJsonObject {
            put("credential_issuer", "https://issuer.example")
            putJsonArray("credential_configuration_ids") {
                add(JsonPrimitive("mDL"))
            }
            put("credential_issuer_metadata", buildIssuerMetadataJson(
                credentialEndpoint = "https://spoofed.example/credential",
                nonceEndpoint = "https://spoofed.example/nonce",
                displayName = "Spoofed Issuer",
            ))
            putJsonObject("authorization_server_metadata") {
                put("issuer", "https://issuer.example")
                put("token_endpoint", "https://spoofed.example/token")
            }
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", "code-123")
                }
            }
        }.toString()
        val sameIssuerOfferUri =
            "openid-credential-offer://?credential_offer=${inlineSameIssuerOfferJson.encodeURLParameter()}"

        val crossOriginAsOfferJson = buildJsonObject {
            put("credential_issuer", "https://issuer.example")
            putJsonArray("credential_configuration_ids") {
                add(JsonPrimitive("mDL"))
            }
            put("credential_issuer_metadata", buildIssuerMetadataJson(
                authorizationServers = listOf("https://as.example"),
                displayName = "Inline Issuer",
            ))
            putJsonObject("authorization_server_metadata") {
                put("issuer", "https://as.example")
                put("token_endpoint", "https://spoofed-as.example/token")
            }
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", "code-123")
                }
            }
        }.toString()
        val crossOriginAsOfferUri =
            "openid-credential-offer://?credential_offer=${crossOriginAsOfferJson.encodeURLParameter()}"

        withContext(testEnvironment(httpClient)) {
            // 1. origin == null (QR/deep link) ignores inline metadata and fetches well-known.
            val nullOriginClient = OpenID4VCI.createClientFromOffer(
                offerUri = sameIssuerOfferUri,
                clientPreferences = clientPreferences,
                origin = null,
            )
            assertEquals("Genuine Issuer", nullOriginClient.getMetadata().display.text)
            assertEquals(1, genuineIssuerFetches)
            assertEquals(1, genuineAsFetches)

            // 2. Mismatched origin ignores inline metadata and fetches well-known.
            IssuerConfiguration.clearCache()
            val evilOriginClient = OpenID4VCI.createClientFromOffer(
                offerUri = sameIssuerOfferUri,
                clientPreferences = clientPreferences,
                origin = "https://evil.example",
            )
            assertEquals("Genuine Issuer", evilOriginClient.getMetadata().display.text)
            assertEquals(2, genuineIssuerFetches)
            assertEquals(2, genuineAsFetches)

            // 3. Matching issuer origin accepts inline issuer metadata, but ignores cross-origin AS metadata.
            IssuerConfiguration.clearCache()
            val crossAsClient = OpenID4VCIProvisioningClient.createFromOffer(
                offerUri = crossOriginAsOfferUri,
                clientPreferences = clientPreferences,
                origin = "https://issuer.example",
            )
            assertEquals("Inline Issuer", crossAsClient.getMetadata().display.text)
            assertEquals("https://as.example/token", crossAsClient.authorizationConfiguration.tokenEndpoint)
            assertEquals(2, genuineIssuerFetches)
            assertEquals(1, delegatedAsFetches)
        }
    }

    @Test
    fun oauthResponseValidatesRfc9207IssParameter() = runTest {
        suspend fun runAuthResponse(
            issSupported: Boolean,
            redirectQuery: String,
        ) {
            val mockEngine = MockEngine { request ->
                when (request.url.toString()) {
                    "https://issuer.example/.well-known/openid-credential-issuer" -> respond(
                        content = buildIssuerMetadataJson().toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                    "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                        content = buildJsonObject {
                            put("issuer", "https://issuer.example")
                            put("authorization_endpoint", "https://issuer.example/authorize")
                            put("token_endpoint", "https://issuer.example/token")
                            put("pushed_authorization_request_endpoint", "https://issuer.example/par")
                            put("authorization_response_iss_parameter_supported", issSupported)
                            putJsonArray("token_endpoint_auth_methods_supported") {
                                add(JsonPrimitive("attest_jwt_client_auth"))
                            }
                        }.toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                    "https://issuer.example/par" -> respond(
                        content = """{"request_uri":"urn:example:par1","expires_in":60}""",
                        status = HttpStatusCode.Created,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                    "https://issuer.example/token" -> respond(
                        content = """{"access_token":"at-1","expires_in":3600}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                    else -> error("Unexpected HTTP request to ${request.url}")
                }
            }
            val offerJson = """
                {
                  "credential_issuer": "https://issuer.example",
                  "credential_configuration_ids": ["mDL"],
                  "grants": { "authorization_code": {} }
                }
            """.trimIndent()
            val offerUri = "openid-credential-offer://?credential_offer=${offerJson.encodeURLParameter()}"
            withContext(testEnvironment(HttpClient(mockEngine))) {
                val client = OpenID4VCI.createClientFromOffer(offerUri, clientPreferences)
                val oauth = client.getAuthorizationChallenges().single()
                    as org.multipaz.provisioning.AuthorizationChallenge.OAuth
                client.authorize(
                    org.multipaz.provisioning.AuthorizationResponse.OAuth(
                        id = oauth.id,
                        parameterizedRedirectUrl =
                            "https://example.com/redirect?state=${oauth.state}&$redirectQuery"
                    )
                )
            }
        }

        // Missing iss when supported -> rejected
        assertFailsWith<IllegalStateException> {
            runAuthResponse(issSupported = true, redirectQuery = "code=c1")
        }
        // Mismatched iss -> rejected regardless of metadata flag
        assertFailsWith<IllegalStateException> {
            runAuthResponse(issSupported = true, redirectQuery = "code=c1&iss=https://evil.example")
        }
        assertFailsWith<IllegalStateException> {
            runAuthResponse(issSupported = false, redirectQuery = "code=c1&iss=https://evil.example")
        }
        // Matching iss when supported -> accepted
        runAuthResponse(
            issSupported = true,
            redirectQuery = "code=c1&iss=${"https://issuer.example".encodeURLParameter()}"
        )
        // Missing iss when not advertised -> accepted
        runAuthResponse(issSupported = false, redirectQuery = "code=c1")
    }

    @Test
    fun parAndTokenResourceLocationsCountAndRefreshBinding() = runTest {
        var parResource: String? = null
        var parAuthDetails: String? = null
        var tokenResource: String? = null
        var returnBadLocations = false
        var returnSwitchedConfig = false
        var credentialCountToReturn = 1

        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    val base = buildIssuerMetadataJson(nonceEndpoint = "https://issuer.example/nonce")
                    val configs = buildJsonObject {
                        base["credential_configurations_supported"]!!.jsonObject.forEach { (k, v) -> put(k, v) }
                        put("mDL_alt", base["credential_configurations_supported"]!!.jsonObject["mDL"]!!)
                    }
                    respond(
                        content = buildJsonObject {
                            base.forEach { (k, v) -> put(k, v) }
                            put("credential_configurations_supported", configs)
                        }.toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildAuthorizationMetadataJson(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/par" -> {
                    val form = request.body.toByteArray().decodeToString().parseUrlEncodedParameters()
                    parResource = form["resource"]
                    parAuthDetails = form["authorization_details"]
                    respond(
                        content = """{"request_uri":"urn:example:par1","expires_in":60}""",
                        status = HttpStatusCode.Created,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/token" -> {
                    val form = request.body.toByteArray().decodeToString().parseUrlEncodedParameters()
                    tokenResource = form["resource"]
                    val grantType = form["grant_type"]
                    val locationsUrl = if (returnBadLocations) {
                        "https://other.example"
                    } else {
                        "https://issuer.example"
                    }
                    val respConfig = if (returnSwitchedConfig) "mDL_alt" else "mDL"
                    respond(
                        content = """
                            {
                              "access_token": "at-$grantType",
                              "expires_in": 1,
                              "refresh_token": "rt-1",
                              "authorization_details": [
                                {
                                  "type": "openid_credential",
                                  "credential_configuration_id": "$respConfig",
                                  "credential_identifiers": ["id-1"],
                                  "locations": ["$locationsUrl"]
                                }
                              ]
                            }
                        """.trimIndent(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/nonce" -> respond(
                    content = """{"c_nonce":"nonce-1"}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/credential" -> {
                    val credsJson = buildString {
                        append("""{"credentials":[""")
                        repeat(credentialCountToReturn) { idx ->
                            if (idx > 0) append(',')
                            append("""{"credential":"bWRsLWNib3I"}""")
                        }
                        append("]}")
                    }
                    respond(
                        content = credsJson,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }

        val offerJson = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "grants": { "authorization_code": {} }
            }
        """.trimIndent()
        val offerUri = "openid-credential-offer://?credential_offer=${offerJson.encodeURLParameter()}"

        withContext(testEnvironment(HttpClient(mockEngine))) {
            // 1. Unknown configurationId in offer rejected
            val badConfigOffer = """
                {
                  "credential_issuer": "https://issuer.example",
                  "credential_configuration_ids": ["unknown_config"],
                  "grants": { "authorization_code": {} }
                }
            """.trimIndent()
            assertFailsWith<IllegalStateException> {
                OpenID4VCI.createClientFromOffer(
                    "openid-credential-offer://?credential_offer=${badConfigOffer.encodeURLParameter()}",
                    clientPreferences
                )
            }

            // 2. Valid auth_code PAR & token include resource + locations
            val client = OpenID4VCI.createClientFromOffer(offerUri, clientPreferences)
            val oauth = client.getAuthorizationChallenges().single()
                as org.multipaz.provisioning.AuthorizationChallenge.OAuth
            assertEquals("https://issuer.example", parResource)
            val parDetailsArr = Json.parseToJsonElement(parAuthDetails!!).jsonArray
            val parLocations = parDetailsArr.single().jsonObject["locations"]!!.jsonArray
            assertEquals("https://issuer.example", parLocations.single().jsonPrimitive.content)

            client.authorize(
                org.multipaz.provisioning.AuthorizationResponse.OAuth(
                    id = oauth.id,
                    parameterizedRedirectUrl = "https://example.com/redirect?code=c1&state=${oauth.state}"
                )
            )
            assertEquals("https://issuer.example", tokenResource)

            // 3. Returning fewer credentials than attested keys throws
            client.getKeyBindingChallenge()
            val key1 = secureArea.createKey(alias = null, createKeySettings = CreateKeySettings())
            val key2 = secureArea.createKey(alias = null, createKeySettings = CreateKeySettings())
            credentialCountToReturn = 1
            val countErr = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(
                            CredentialKeyAttestation("c1", key1.attestation),
                            CredentialKeyAttestation("c2", key2.attestation)
                        )
                    )
                )
            }
            assertTrue(countErr.message!!.contains("Issuer returned 1 credentials, expected 2"))

            // 4. Token refresh cannot switch credential_configuration_id (expires_in=1 triggers refresh)
            returnSwitchedConfig = true
            val switchErr = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("c1", key1.attestation))
                    )
                )
            }
            assertTrue(switchErr.message!!.contains("switched credential_configuration_id"))

            // 5. Token response with mismatched authorization_details locations fails
            returnSwitchedConfig = false
            returnBadLocations = true
            val locErr = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("c1", key1.attestation))
                    )
                )
            }
            assertTrue(locErr.message!!.contains("does not include issuer"))
        }
    }

    /**
     * Runs the authorization code flow up to the pushed authorization request for configuration `mDL`
     * and returns the PAR form parameters.
     *
     * @param siblingSharesScope whether another configuration of the same format shares the scope of `mDL`.
     * @param authorizationDetailsTypes the `authorization_details_types_supported` authorization server
     *   metadata value, or `null` to omit it.
     * @param tokenAuthorizationDetailsConfigurationIds the `credential_configuration_id` values of the
     *   `openid_credential` authorization details in the token response, or `null` to omit them.
     * @param afterPushedAuthorizationRequest called with the client and its OAuth challenge after the
     *   pushed authorization request, e.g. to continue with the token request.
     */
    private suspend fun pushedAuthorizationRequestParameters(
        siblingSharesScope: Boolean,
        authorizationDetailsTypes: List<String>?,
        tokenAuthorizationDetailsConfigurationIds: List<String>? = null,
        afterPushedAuthorizationRequest: suspend (ProvisioningClient, AuthorizationChallenge.OAuth) -> Unit =
            { _, _ -> }
    ): Parameters {
        IssuerConfiguration.clearCache()
        var parParameters: Parameters? = null
        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    val base = buildIssuerMetadataJson()
                    val mdl = buildJsonObject {
                        base["credential_configurations_supported"]!!.jsonObject["mDL"]!!.jsonObject
                            .forEach { (k, v) -> put(k, v) }
                        put("scope", "org.iso.18013.5.1.mDL")
                    }
                    val sibling = buildJsonObject {
                        mdl.forEach { (k, v) -> put(k, v) }
                        put("scope", if (siblingSharesScope) "org.iso.18013.5.1.mDL" else "other_scope")
                    }
                    respond(
                        content = buildJsonObject {
                            base.forEach { (k, v) -> put(k, v) }
                            putJsonObject("credential_configurations_supported") {
                                put("mDL", mdl)
                                put("mDL_deferred", sibling)
                            }
                        }.toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildJsonObject {
                        Json.parseToJsonElement(buildAuthorizationMetadataJson()).jsonObject
                            .forEach { (k, v) -> put(k, v) }
                        if (authorizationDetailsTypes != null) {
                            putJsonArray("authorization_details_types_supported") {
                                authorizationDetailsTypes.forEach { add(JsonPrimitive(it)) }
                            }
                        }
                    }.toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/par" -> {
                    parParameters = request.body.toByteArray().decodeToString().parseUrlEncodedParameters()
                    respond(
                        content = """{"request_uri":"urn:example:par1","expires_in":60}""",
                        status = HttpStatusCode.Created,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/token" -> respond(
                    content = buildJsonObject {
                        put("access_token", "at")
                        put("expires_in", 3600)
                        if (tokenAuthorizationDetailsConfigurationIds != null) {
                            putJsonArray("authorization_details") {
                                for (id in tokenAuthorizationDetailsConfigurationIds) {
                                    addJsonObject {
                                        put("type", "openid_credential")
                                        put("credential_configuration_id", id)
                                        putJsonArray("credential_identifiers") { add(JsonPrimitive("$id-1")) }
                                    }
                                }
                            }
                        }
                    }.toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        val offerJson = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "grants": { "authorization_code": {} }
            }
        """.trimIndent()
        withContext(testEnvironment(HttpClient(mockEngine))) {
            val client = OpenID4VCI.createClientFromOffer(
                "openid-credential-offer://?credential_offer=${offerJson.encodeURLParameter()}",
                clientPreferences
            )
            val challenge = assertIs<AuthorizationChallenge.OAuth>(client.getAuthorizationChallenges().single())
            afterPushedAuthorizationRequest(client, challenge)
        }
        return assertNotNull(parParameters)
    }

    @Test
    fun parUsesAmbiguousScopeWhenAuthorizationDetailsNotAdvertised() = runTest {
        for (authorizationDetailsTypes in listOf(null, emptyList(), listOf("payment_initiation"))) {
            val par = pushedAuthorizationRequestParameters(
                siblingSharesScope = true,
                authorizationDetailsTypes = authorizationDetailsTypes
            )
            assertEquals("org.iso.18013.5.1.mDL", par["scope"], "types: $authorizationDetailsTypes")
            assertNull(par["authorization_details"], "types: $authorizationDetailsTypes")
        }
    }

    private suspend fun ProvisioningClient.authorizeWithCode(challenge: AuthorizationChallenge.OAuth) =
        authorize(
            AuthorizationResponse.OAuth(
                id = challenge.id,
                parameterizedRedirectUrl = "https://example.com/redirect?code=c1&state=${challenge.state}"
            )
        )

    @Test
    fun tokenResponseForSiblingConfigurationAfterAmbiguousScopeIsRejected() = runTest {
        pushedAuthorizationRequestParameters(
            siblingSharesScope = true,
            authorizationDetailsTypes = null,
            tokenAuthorizationDetailsConfigurationIds = listOf("mDL_deferred")
        ) { client, challenge ->
            val err = assertFailsWith<IllegalStateException> { client.authorizeWithCode(challenge) }
            assertTrue(err.message!!.contains("do not include credential_configuration_id 'mDL'"), err.message)
            assertEquals(setOf("mDL"), client.getMetadata().credentials.keys)
        }
    }

    @Test
    fun tokenResponseForSelectedConfigurationAfterAmbiguousScopeIsAccepted() = runTest {
        for (tokenConfigurationIds in listOf(null, listOf("mDL"), listOf("mDL_deferred", "mDL"))) {
            pushedAuthorizationRequestParameters(
                siblingSharesScope = true,
                authorizationDetailsTypes = null,
                tokenAuthorizationDetailsConfigurationIds = tokenConfigurationIds
            ) { client, challenge ->
                client.authorizeWithCode(challenge)
                assertEquals(setOf("mDL"), client.getMetadata().credentials.keys, "ids: $tokenConfigurationIds")
                assertEquals(
                    tokenConfigurationIds?.let { "mDL-1" },
                    (client as OpenID4VCIProvisioningClient).credentialIdentifier,
                    "ids: $tokenConfigurationIds"
                )
            }
        }
    }

    @Test
    fun parFallsBackToAuthorizationDetailsForAmbiguousScopeWhenAdvertised() = runTest {
        val par = pushedAuthorizationRequestParameters(
            siblingSharesScope = true,
            authorizationDetailsTypes = listOf("openid_credential")
        )
        assertNull(par["scope"])
        val details = Json.parseToJsonElement(par["authorization_details"]!!).jsonArray.single().jsonObject
        assertEquals("openid_credential", details["type"]!!.jsonPrimitive.content)
        assertEquals("mDL", details["credential_configuration_id"]!!.jsonPrimitive.content)
    }

    @Test
    fun parUsesUniqueScopeEvenWhenAuthorizationDetailsAdvertised() = runTest {
        val par = pushedAuthorizationRequestParameters(
            siblingSharesScope = false,
            authorizationDetailsTypes = listOf("openid_credential")
        )
        assertEquals("org.iso.18013.5.1.mDL", par["scope"])
        assertNull(par["authorization_details"])
    }

    private fun multiConfigurationOfferUri(
        configurationIds: List<String>,
        grants: String? = """{ "authorization_code": {} }"""
    ): String {
        val offer = buildJsonObject {
            put("credential_issuer", "https://issuer.example")
            putJsonArray("credential_configuration_ids") {
                configurationIds.forEach { add(JsonPrimitive(it)) }
            }
            grants?.let { put("grants", Json.parseToJsonElement(it)) }
        }
        return "openid-credential-offer://?credential_offer=${offer.toString().encodeURLParameter()}"
    }

    /**
     * Creates a client for an offer naming `mDL` and `loyalty`, which have different scopes.
     *
     * @param credentialId the configuration id to select, or `null` for the default.
     * @param grants the JSON of the `grants` in the offer.
     * @param tokenConfigurationId the `credential_configuration_id` of the authorization details in the
     *   token response, or `null` to omit them.
     * @param onRequest called with the URL and the form parameters of PAR and token requests.
     */
    private suspend fun withMultiConfigurationClient(
        credentialId: String?,
        grants: String = """{ "authorization_code": {} }""",
        tokenConfigurationId: String? = null,
        onRequest: (String, Parameters) -> Unit = { _, _ -> },
        block: suspend (OpenID4VCIProvisioningClient) -> Unit
    ) {
        IssuerConfiguration.clearCache()
        val mockEngine = MockEngine { request ->
            val url = request.url.toString()
            val json = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            when (url) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    val base = buildIssuerMetadataJson()
                    val mdl = base["credential_configurations_supported"]!!.jsonObject["mDL"]!!.jsonObject
                    respond(
                        content = buildJsonObject {
                            base.forEach { (k, v) -> put(k, v) }
                            putJsonObject("credential_configurations_supported") {
                                for (id in listOf("mDL", "loyalty", "not_offered")) {
                                    putJsonObject(id) {
                                        mdl.forEach { (k, v) -> put(k, v) }
                                        put("scope", "${id}_scope")
                                    }
                                }
                            }
                        }.toString(),
                        headers = json
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" ->
                    respond(content = buildAuthorizationMetadataJson(), headers = json)
                "https://issuer.example/par" -> {
                    onRequest(url, request.body.toByteArray().decodeToString().parseUrlEncodedParameters())
                    respond(
                        content = """{"request_uri":"urn:example:par1","expires_in":60}""",
                        status = HttpStatusCode.Created,
                        headers = json
                    )
                }
                "https://issuer.example/token" -> {
                    onRequest(url, request.body.toByteArray().decodeToString().parseUrlEncodedParameters())
                    respond(
                        content = buildJsonObject {
                            put("access_token", "at")
                            put("expires_in", 3600)
                            if (tokenConfigurationId != null) {
                                putJsonArray("authorization_details") {
                                    addJsonObject {
                                        put("type", "openid_credential")
                                        put("credential_configuration_id", tokenConfigurationId)
                                        putJsonArray("credential_identifiers") {
                                            add(JsonPrimitive("$tokenConfigurationId-1"))
                                        }
                                    }
                                }
                            }
                        }.toString(),
                        headers = json
                    )
                }
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }
        withContext(testEnvironment(HttpClient(mockEngine))) {
            block(
                OpenID4VCI.createClientFromOffer(
                    offerUri = multiConfigurationOfferUri(listOf("mDL", "loyalty"), grants),
                    clientPreferences = clientPreferences,
                    credentialId = credentialId
                ) as OpenID4VCIProvisioningClient
            )
        }
    }

    private val preauthorizedGrants =
        """{ "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "pre" } }"""

    @Test
    fun offerInfoListsAllOfferedConfigurationsForEveryGrantType() = runTest {
        val httpClient = HttpClient(MockEngine { error("Unexpected HTTP request to ${it.url}") })
        for (grants in listOf(null, """{ "authorization_code": {} }""", preauthorizedGrants)) {
            assertEquals(
                OpenID4VCIOfferInfo("https://issuer.example", listOf("mDL", "loyalty")),
                OpenID4VCI.getOfferInfo(
                    multiConfigurationOfferUri(listOf("mDL", "loyalty", "mDL"), grants),
                    httpClient
                ),
                "grants: $grants"
            )
        }
    }

    @Test
    fun offerInfoRejectsMalformedConfigurationIds() = runTest {
        val httpClient = HttpClient(MockEngine { error("Unexpected HTTP request to ${it.url}") })
        for (ids in listOf("[]", """["mDL", ""]""", """["mDL", 1]""", """["mDL", null]""", """["mDL", {}]""")) {
            val offer = """{ "credential_issuer": "https://issuer.example", "credential_configuration_ids": $ids }"""
            assertFailsWith<IllegalStateException>("ids: $ids") {
                OpenID4VCI.getOfferInfo(
                    "openid-credential-offer://?credential_offer=${offer.encodeURLParameter()}",
                    httpClient
                )
            }
        }
    }

    @Test
    fun selectedOfferConfigurationIsAuthorized() = runTest {
        for ((credentialId, expected) in listOf(null to "mDL", "mDL" to "mDL", "loyalty" to "loyalty")) {
            var scope: String? = null
            withMultiConfigurationClient(
                credentialId = credentialId,
                onRequest = { url, parameters -> if (url.endsWith("/par")) scope = parameters["scope"] }
            ) { client ->
                assertEquals(setOf(expected), client.getMetadata().credentials.keys)
                val challenge = assertIs<AuthorizationChallenge.OAuth>(client.getAuthorizationChallenges().single())
                assertEquals("${expected}_scope", scope)
                client.authorizeWithCode(challenge)
                assertEquals(expected, client.authorizationData.configurationId)
            }
        }
    }

    @Test
    fun selectedOfferConfigurationIsUsedWithPreauthorizedCode() = runTest {
        var details: String? = null
        withMultiConfigurationClient(
            credentialId = "loyalty",
            grants = preauthorizedGrants,
            tokenConfigurationId = "loyalty",
            onRequest = { _, parameters -> details = parameters["authorization_details"] }
        ) { client ->
            assertTrue(client.getAuthorizationChallenges().isEmpty())
            val requested = Json.parseToJsonElement(assertNotNull(details)).jsonArray.single().jsonObject
            assertEquals("loyalty", requested["credential_configuration_id"]!!.jsonPrimitive.content)
            assertEquals("loyalty-1", client.credentialIdentifier)
        }
    }

    @Test
    fun selectingConfigurationOutsideOfferIsRejected() = runTest {
        for (credentialId in listOf("not_offered", "unknown", "MDL", "")) {
            val err = assertFailsWith<IllegalArgumentException>("id: $credentialId") {
                withMultiConfigurationClient(credentialId) { }
            }
            assertTrue(err.message!!.contains("is not in the credential offer"), err.message)
        }
    }

    @Test
    fun tokenResponseCannotOverrideSelectedOfferConfiguration() = runTest {
        withMultiConfigurationClient(
            credentialId = "loyalty",
            grants = preauthorizedGrants,
            tokenConfigurationId = "mDL"
        ) { client ->
            val err = assertFailsWith<IllegalStateException> { client.getAuthorizationChallenges() }
            assertTrue(err.message!!.contains("'loyalty' that was selected from the credential offer"), err.message)
            assertEquals("loyalty", client.configurationId)
            assertNull(client.token)
        }
    }

    @Test
    fun tokenRefreshRejectsConfigSwitchWithoutRefreshTokenInResponseAndPreservesState() = runTest {
        var nextRefreshTokenInResponse: String? = "rt-initial"
        var nextConfigIdInResponse = "mDL_alt"
        var nextLocationsUrl = "https://issuer.example"
        var tokenCounter = 0

        val mockEngine = MockEngine { request ->
            when (request.url.toString()) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    val base = buildIssuerMetadataJson(nonceEndpoint = "https://issuer.example/nonce")
                    val configs = buildJsonObject {
                        base["credential_configurations_supported"]!!.jsonObject.forEach { (k, v) -> put(k, v) }
                        put("mDL_alt", base["credential_configurations_supported"]!!.jsonObject["mDL"]!!)
                    }
                    respond(
                        content = buildJsonObject {
                            base.forEach { (k, v) -> put(k, v) }
                            put("credential_configurations_supported", configs)
                        }.toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildAuthorizationMetadataJson(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/par" -> respond(
                    content = """{"request_uri":"urn:example:par1","expires_in":60}""",
                    status = HttpStatusCode.Created,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/token" -> {
                    tokenCounter += 1
                    val responseJson = buildJsonObject {
                        put("access_token", "at-$tokenCounter")
                        put("expires_in", 1)
                        nextRefreshTokenInResponse?.let { put("refresh_token", it) }
                        putJsonArray("authorization_details") {
                            addJsonObject {
                                put("type", "openid_credential")
                                put("credential_configuration_id", nextConfigIdInResponse)
                                putJsonArray("credential_identifiers") {
                                    add(JsonPrimitive("id-$tokenCounter"))
                                }
                                putJsonArray("locations") {
                                    add(JsonPrimitive(nextLocationsUrl))
                                }
                            }
                        }
                    }
                    respond(
                        content = responseJson.toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/nonce" -> respond(
                    content = """{"c_nonce":"nonce-1"}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://issuer.example/credential" -> respond(
                    content = """{"credentials":[{"credential":"bWRsLWNib3I"}]}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected HTTP request to ${request.url}")
            }
        }

        val authCodeOfferJson = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "grants": { "authorization_code": {} }
            }
        """.trimIndent()
        val authCodeOfferUri =
            "openid-credential-offer://?credential_offer=${authCodeOfferJson.encodeURLParameter()}"

        val preAuthOfferJson = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "grants": {
                "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                  "pre-authorized_code": "preauth-code-1"
                }
              }
            }
        """.trimIndent()
        val preAuthOfferUri =
            "openid-credential-offer://?credential_offer=${preAuthOfferJson.encodeURLParameter()}"

        val httpClient = HttpClient(mockEngine)
        withContext(testEnvironment(httpClient)) {
            // 1. Initial authorization_code exchange returning both refresh_token and a valid
            //    alternate credential_configuration_id must succeed (must not be mistaken for refresh).
            val client = OpenID4VCIProvisioningClient.createFromOffer(authCodeOfferUri, clientPreferences)
            val oauth = client.getAuthorizationChallenges().single()
                as AuthorizationChallenge.OAuth
            client.authorize(
                org.multipaz.provisioning.AuthorizationResponse.OAuth(
                    id = oauth.id,
                    parameterizedRedirectUrl = "https://example.com/redirect?code=c1&state=${oauth.state}"
                )
            )
            assertEquals("at-1", client.token)
            assertEquals("rt-initial", client.authorizationData.refreshToken)
            assertEquals("mDL_alt", client.authorizationData.configurationId)
            assertTrue(client.getMetadata().credentials.containsKey("mDL_alt"))

            client.getKeyBindingChallenge()
            val key = secureArea.createKey(alias = null, createKeySettings = CreateKeySettings())
            val keyBinding = KeyBindingInfo.Attestation(
                listOf(CredentialKeyAttestation("c1", key.attestation))
            )

            // 2. Refresh response that omits refresh_token AND switches credential_configuration_id
            //    must be rejected and must not mutate token or authorizationData.
            nextRefreshTokenInResponse = null
            nextConfigIdInResponse = "mDL"
            val switchWithoutRtErr = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(keyBinding)
            }
            assertTrue(switchWithoutRtErr.message!!.contains("switched credential_configuration_id"))
            assertEquals("at-1", client.token)
            assertEquals("rt-initial", client.authorizationData.refreshToken)
            assertEquals("mDL_alt", client.authorizationData.configurationId)

            // 3. Refresh response returning a rotated refresh_token but failing locations validation
            //    must not overwrite the stored access_token or refresh_token.
            nextRefreshTokenInResponse = "rt-poisoned"
            nextConfigIdInResponse = "mDL_alt"
            nextLocationsUrl = "https://other.example"
            val locErr = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(keyBinding)
            }
            assertTrue(locErr.message!!.contains("does not include issuer"))
            assertEquals("at-1", client.token)
            assertEquals("rt-initial", client.authorizationData.refreshToken)
            assertEquals("mDL_alt", client.authorizationData.configurationId)

            // 4. Positive control: valid refresh keeping mDL_alt (and omitting refresh_token) succeeds
            //    while preserving the existing refresh_token.
            nextRefreshTokenInResponse = null
            nextConfigIdInResponse = "mDL_alt"
            nextLocationsUrl = "https://issuer.example"
            val credentials = client.obtainCredentials(keyBinding)
            assertEquals(1, credentials.certifications.size)
            assertEquals("at-4", client.token)
            assertEquals("rt-initial", client.authorizationData.refreshToken)
            assertEquals("mDL_alt", client.authorizationData.configurationId)

            // 5. Initial pre-authorized_code exchange returning both refresh_token and a valid
            //    alternate credential_configuration_id also succeeds.
            nextRefreshTokenInResponse = "rt-preauth"
            nextConfigIdInResponse = "mDL_alt"
            nextLocationsUrl = "https://issuer.example"
            val preAuthClient = OpenID4VCIProvisioningClient.createFromOffer(preAuthOfferUri, clientPreferences)
            assertTrue(preAuthClient.getAuthorizationChallenges().isEmpty())
            assertEquals("rt-preauth", preAuthClient.authorizationData.refreshToken)
            assertEquals("mDL_alt", preAuthClient.authorizationData.configurationId)
        }
        httpClient.close()
    }

    @Test
    fun offerAndImageFetchEnforceUrlsRedirectsSizesAndLazyLoading() = runTest {
        val fetchedUrls = mutableListOf<String>()
        val pngStub = ByteArray(16) { it.toByte() }
        val mockEngine = MockEngine { request ->
            val url = request.url.toString()
            fetchedUrls.add(url)
            when (url) {
                "https://issuer.example/.well-known/openid-credential-issuer" -> {
                    val base = buildIssuerMetadataJson()
                    val mDLConfig = base["credential_configurations_supported"]!!.jsonObject["mDL"]!!.jsonObject
                    val withImages = buildJsonObject {
                        base.forEach { (k, v) -> put(k, v) }
                        putJsonObject("credential_configurations_supported") {
                            putJsonObject("mDL") {
                                mDLConfig.forEach { (k, v) -> put(k, v) }
                                putJsonArray("display") {
                                    addJsonObject {
                                        put("name", "mDL")
                                        put("locale", "en-US")
                                        putJsonObject("logo") {
                                            put("uri", "https://cdn.example/mdl-logo.png")
                                        }
                                    }
                                }
                            }
                            putJsonObject("unused_other") {
                                mDLConfig.forEach { (k, v) -> put(k, v) }
                                putJsonArray("display") {
                                    addJsonObject {
                                        put("name", "Other")
                                        put("locale", "en-US")
                                        putJsonObject("logo") {
                                            put("uri", "https://unreached.example/other.png")
                                        }
                                    }
                                }
                            }
                        }
                    }
                    respond(
                        content = withImages.toString(),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                "https://issuer.example/.well-known/oauth-authorization-server" -> respond(
                    content = buildAuthorizationMetadataJson(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                "https://cdn.example/mdl-logo.png" -> respond(
                    content = pngStub,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "image/png")
                )
                "https://cdn.example/redirect-to-loopback" -> respond(
                    content = ByteArray(0),
                    status = HttpStatusCode.Found,
                    headers = headersOf(HttpHeaders.Location, "https://127.0.0.1/internal.png")
                )
                "https://cdn.example/redirect-to-public" -> respond(
                    content = ByteArray(0),
                    status = HttpStatusCode.Found,
                    headers = headersOf(HttpHeaders.Location, "https://cdn.example/mdl-logo.png")
                )
                "https://cdn.example/oversized.png" -> respond(
                    content = ByteArray(2 * 1024 * 1024 + 1),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "image/png")
                )
                "https://issuer.example/oversized-offer" -> respond(
                    content = "x".repeat(256 * 1024 + 1),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected HTTP request to $url")
            }
        }
        val httpClient = HttpClient(mockEngine)

        // 1. Both credential_offer and credential_offer_uri rejected
        assertFailsWith<IllegalStateException> {
            withContext(testEnvironment(httpClient)) {
                OpenID4VCI.createClientFromOffer(
                    "openid-credential-offer://?credential_offer=%7B%7D&credential_offer_uri=https%3A%2F%2Fissuer.example%2Fo",
                    clientPreferences
                )
            }
        }

        // 2. Disallowed offer URIs & oversized offer rejected
        val badOfferUris = listOf(
            "http://issuer.example/offer",
            "https://127.0.0.1/offer",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/offer",
            "https://issuer.example/oversized-offer",
        )
        withContext(testEnvironment(httpClient)) {
            for (badUri in badOfferUris) {
                assertFailsWith<IllegalStateException>("Expected rejection for $badUri") {
                    OpenID4VCI.createClientFromOffer(
                        "openid-credential-offer://?credential_offer_uri=${badUri.encodeURLParameter()}",
                        clientPreferences
                    )
                }
            }
            assertFalse(fetchedUrls.any { it.contains("127.0.0.1") || it.contains("169.254") || it.contains("::1") })
        }

        // 3. Lazy loading fetches only selected config's image, not unused configs
        val mDlOffer = """
            {
              "credential_issuer": "https://issuer.example",
              "credential_configuration_ids": ["mDL"],
              "grants": { "authorization_code": {} }
            }
        """.trimIndent()
        withContext(testEnvironment(httpClient)) {
            val client = OpenID4VCI.createClientFromOffer(
                "openid-credential-offer://?credential_offer=${mDlOffer.encodeURLParameter()}",
                clientPreferences
            )
            assertNotNull(client.getMetadata().credentials["mDL"]?.display?.logo)
            assertTrue("https://cdn.example/mdl-logo.png" in fetchedUrls)
            assertFalse("https://unreached.example/other.png" in fetchedUrls)
        }

        // 4. External image redirect & size checks via IssuerConfiguration
        val jsonParsing = JsonParsing("Test")
        assertFailsWith<IllegalStateException> {
            jsonParsing.readBoundedBytes(
                httpClient = httpClient,
                uri = "https://cdn.example/redirect-to-loopback",
                maxBytes = MAX_OPENID4VCI_IMAGE_BYTES,
                label = "Display image",
                validateRedirectTarget = true
            )
        }
        assertFalse("https://127.0.0.1/internal.png" in fetchedUrls)

        val validRedirected = jsonParsing.readBoundedBytes(
            httpClient = httpClient,
            uri = "https://cdn.example/redirect-to-public",
            maxBytes = MAX_OPENID4VCI_IMAGE_BYTES,
            label = "Display image",
            validateRedirectTarget = true
        )
        assertEquals(pngStub.toList(), validRedirected!!.toList())

        assertFailsWith<IllegalStateException> {
            jsonParsing.readBoundedBytes(
                httpClient = httpClient,
                uri = "https://cdn.example/oversized.png",
                maxBytes = MAX_OPENID4VCI_IMAGE_BYTES,
                label = "Display image",
                validateRedirectTarget = true
            )
        }
    }

    @Test
    fun authorizationConfigurationAuthMethodPriorityAndFailClosed() = runTest {
        suspend fun parseWithMethods(vararg methods: String): AuthorizationConfiguration {
            val metadata = buildJsonObject {
                put("issuer", "https://issuer.example")
                put("token_endpoint", "https://issuer.example/token")
                putJsonArray("token_endpoint_auth_methods_supported") {
                    for (m in methods) add(JsonPrimitive(m))
                }
            }
            return AuthorizationConfiguration.get(
                url = "https://issuer.example",
                clientPreferences = clientPreferences,
                authorizationServerMetadata = metadata
            )
        }

        assertEquals(
            ClientAuthenticationType.CLIENT_ATTESTATION,
            parseWithMethods("none", "private_key_jwt", "attest_jwt_client_auth").clientAuthentication
        )
        assertEquals(
            ClientAuthenticationType.CLIENT_ASSERTION,
            parseWithMethods("none", "private_key_jwt").clientAuthentication
        )
        assertEquals(
            ClientAuthenticationType.NONE,
            parseWithMethods("none").clientAuthentication
        )
        assertFailsWith<IllegalStateException> {
            parseWithMethods("client_secret_basic")
        }
    }

    @Test
    fun originMatchesUrlValidatesOriginStrictly() {
        assertTrue(originMatchesUrl("https://issuer.example", "https://issuer.example"))
        assertTrue(originMatchesUrl("https://ISSUER.EXAMPLE", "https://issuer.example/tenant/v1"))
        assertTrue(originMatchesUrl("https://issuer.example:443", "https://issuer.example"))
        assertFalse(originMatchesUrl("http://issuer.example:80", "http://issuer.example/path"))
        assertTrue(originMatchesUrl("https://issuer.example/", "https://issuer.example"))

        assertFalse(originMatchesUrl("https://issuer.example:8443", "https://issuer.example"))
        assertFalse(originMatchesUrl("http://issuer.example", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://issuer.example", "https://other.example"))
        assertFalse(originMatchesUrl("android:apk-key-hash:abc123", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://issuer.example/subpath", "https://issuer.example/subpath"))
        assertFalse(originMatchesUrl("https://issuer.example?a=1", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://issuer.example#frag", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://issuer.example?", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://issuer.example#", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://user@issuer.example", "https://issuer.example"))
        assertFalse(originMatchesUrl("https://issuer.example", "https://user@issuer.example"))
        assertFalse(originMatchesUrl("", "https://issuer.example"))
        assertFalse(originMatchesUrl("not-a-url", "https://issuer.example"))
    }

    @Test
    fun oversizedResponsesAreRejectedEarlyAcrossAllOpenId4VciEndpoints() = runTest {
        val chunkBytes = 64 * 1024
        val jsonHeaders = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())

        // 1. IssuerConfiguration & AuthorizationConfiguration well-known metadata (> 2 MiB)
        var issuerMetaStream: StreamingByteReadChannel? = null
        var asMetaStream: StreamingByteReadChannel? = null
        val metaClient = HttpClient(MockEngine { request ->
            when (request.url.toString()) {
                "https://oversized-issuer.example/.well-known/openid-credential-issuer" -> respondStreamingBytes(
                    totalBytes = 12 * 1024 * 1024L,
                    chunkSize = chunkBytes,
                    headers = jsonHeaders,
                ) { issuerMetaStream = it }
                "https://oversized-as.example/.well-known/oauth-authorization-server" -> respondStreamingBytes(
                    totalBytes = 12 * 1024 * 1024L,
                    chunkSize = chunkBytes,
                    headers = jsonHeaders,
                ) { asMetaStream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        try {
            val issuerErr = assertFailsWith<IllegalStateException> {
                IssuerConfiguration.get(
                    url = "https://oversized-issuer.example",
                    httpClient = metaClient,
                    clientPreferences = clientPreferences,
                )
            }
            assertTrue(issuerErr.message.orEmpty().contains("maximum size"))
            assertNotNull(issuerMetaStream).assertAbortedEarly(
                MAX_OPENID4VCI_METADATA_BYTES.toLong(),
                "Issuer metadata",
            )

            withContext(testEnvironment(metaClient)) {
                val asErr = assertFailsWith<IllegalStateException> {
                    AuthorizationConfiguration.get(
                        url = "https://oversized-as.example",
                        clientPreferences = clientPreferences,
                    )
                }
                assertTrue(asErr.message.orEmpty().contains("maximum size"))
                assertNotNull(asMetaStream).assertAbortedEarly(
                    MAX_OPENID4VCI_METADATA_BYTES.toLong(),
                    "AS metadata",
                )
            }
        } finally {
            metaClient.close()
        }

        val baseIssuerMetadata = Json.parseToJsonElement(
            """
            {
              "credential_issuer": "https://issuer.example",
              "nonce_endpoint": "https://issuer.example/nonce",
              "credential_endpoint": "https://issuer.example/credential",
              "notification_endpoint": "https://issuer.example/notification",
              "credential_configurations_supported": {
                "mDL": {
                  "format": "mso_mdoc",
                  "doctype": "org.iso.18013.5.1.mDL",
                  "proof_types_supported": {
                    "jwt": { "proof_signing_alg_values_supported": ["ES256"] }
                  }
                }
              }
            }
            """.trimIndent()
        ).jsonObject
        val baseAuthMetadata = Json.parseToJsonElement(
            """
            {
              "issuer": "https://issuer.example",
              "challenge_endpoint": "https://issuer.example/challenge",
              "pushed_authorization_request_endpoint": "https://issuer.example/par",
              "authorization_endpoint": "https://issuer.example/auth",
              "token_endpoint": "https://issuer.example/token",
              "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth"]
            }
            """.trimIndent()
        ).jsonObject

        suspend fun newClient(
            httpClient: HttpClient,
            offer: CredentialOffer = CredentialOffer.Grantless("https://issuer.example", "mDL"),
        ): OpenID4VCIProvisioningClient = OpenID4VCIProvisioningClient(
            clientPreferences = clientPreferences,
            credentialOffer = offer,
            issuerConfiguration = IssuerConfiguration.get(
                url = "https://issuer.example",
                httpClient = httpClient,
                clientPreferences = clientPreferences,
                credentialIssuerMetadata = baseIssuerMetadata,
            ),
            authorizationConfiguration = AuthorizationConfiguration.get(
                url = "https://issuer.example",
                clientPreferences = clientPreferences,
                authorizationServerMetadata = baseAuthMetadata,
            ),
            secureArea = secureArea,
            authorizationData = OpenID4VCIAuthorizationData(
                issuerUri = "https://issuer.example",
                configurationId = "mDL",
                secureAreaId = secureArea.identifier,
                authorizationServer = null,
            ),
        )

        // 2. Nonce endpoint (> 256 KiB)
        var nonceStream: StreamingByteReadChannel? = null
        val nonceClient = HttpClient(MockEngine {
            respondStreamingBytes(8 * 1024 * 1024L, chunkBytes, headers = jsonHeaders) { nonceStream = it }
        })
        withContext(testEnvironment(nonceClient)) {
            val client = newClient(nonceClient)
            val err = assertFailsWith<IllegalStateException> { client.getKeyBindingChallenge() }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertNotNull(nonceStream).assertAbortedEarly(MAX_OPENID4VCI_RESPONSE_BYTES.toLong(), "Nonce")
        }
        nonceClient.close()

        // 3. Challenge endpoint (> 256 KiB)
        var challengeStream: StreamingByteReadChannel? = null
        val challengeClient = HttpClient(MockEngine {
            respondStreamingBytes(8 * 1024 * 1024L, chunkBytes, headers = jsonHeaders) { challengeStream = it }
        })
        withContext(testEnvironment(challengeClient)) {
            val client = newClient(
                challengeClient,
                CredentialOffer.AuthorizationCode("https://issuer.example", "mDL", null, null),
            )
            val err = assertFailsWith<IllegalStateException> { client.getAuthorizationChallenges() }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertNotNull(challengeStream).assertAbortedEarly(MAX_OPENID4VCI_RESPONSE_BYTES.toLong(), "Challenge")
        }
        challengeClient.close()

        // 4. PAR endpoint: HTTP 201 > 256 KiB, and HTTP 400 oversized error snippet bounded
        var par201Stream: StreamingByteReadChannel? = null
        val par201Client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/challenge" -> respond("""{"attestation_challenge":"c"}""", HttpStatusCode.OK)
                "/par" -> respondStreamingBytes(
                    8 * 1024 * 1024L,
                    chunkBytes,
                    status = HttpStatusCode.Created,
                    headers = jsonHeaders,
                ) { par201Stream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(par201Client)) {
            val client = newClient(
                par201Client,
                CredentialOffer.AuthorizationCode("https://issuer.example", "mDL", null, null),
            )
            val err = assertFailsWith<IllegalStateException> { client.getAuthorizationChallenges() }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertNotNull(par201Stream).assertAbortedEarly(MAX_OPENID4VCI_RESPONSE_BYTES.toLong(), "PAR 201")
        }
        par201Client.close()

        var par400Stream: StreamingByteReadChannel? = null
        val par400Client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/challenge" -> respond("""{"attestation_challenge":"c"}""", HttpStatusCode.OK)
                "/par" -> respondStreamingBytes(
                    8 * 1024 * 1024L,
                    chunkBytes,
                    status = HttpStatusCode.BadRequest,
                    headers = jsonHeaders,
                ) { par400Stream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(par400Client)) {
            val client = newClient(
                par400Client,
                CredentialOffer.AuthorizationCode("https://issuer.example", "mDL", null, null),
            )
            assertFailsWith<IllegalStateException> { client.getAuthorizationChallenges() }
            assertNotNull(par400Stream).assertAbortedEarly(MAX_OPENID4VCI_ERROR_SNIPPET_BYTES.toLong(), "PAR error")
        }
        par400Client.close()

        // 5. Token endpoint: 200 > 1 MiB, tx_code non-200 > 64 KiB, non-tx non-200 snippet bounded
        var token200Stream: StreamingByteReadChannel? = null
        val token200Client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/challenge" -> respond("""{"attestation_challenge":"c"}""", HttpStatusCode.OK)
                "/token" -> respondStreamingBytes(
                    10 * 1024 * 1024L,
                    chunkBytes,
                    status = HttpStatusCode.OK,
                    headers = jsonHeaders,
                ) { token200Stream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(token200Client)) {
            val client = newClient(
                token200Client,
                CredentialOffer.PreauthorizedCode("https://issuer.example", "mDL", null, "pre", null),
            )
            val err = assertFailsWith<IllegalStateException> { client.getAuthorizationChallenges() }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertNotNull(token200Stream).assertAbortedEarly(
                MAX_OPENID4VCI_TOKEN_RESPONSE_BYTES.toLong(),
                "Token 200",
            )
        }
        token200Client.close()

        var tokenTxErrStream: StreamingByteReadChannel? = null
        val tokenTxErrClient = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/challenge" -> respond("""{"attestation_challenge":"c"}""", HttpStatusCode.OK)
                "/token" -> respondStreamingBytes(
                    8 * 1024 * 1024L,
                    chunkBytes,
                    status = HttpStatusCode.BadRequest,
                    headers = jsonHeaders,
                ) { tokenTxErrStream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(tokenTxErrClient)) {
            val client = newClient(
                tokenTxErrClient,
                CredentialOffer.PreauthorizedCode(
                    "https://issuer.example",
                    "mDL",
                    null,
                    "pre",
                    SecretCodeRequest(description = "PIN", length = 4, isNumeric = true),
                ),
            )
            val challenges = client.getAuthorizationChallenges()
            assertEquals(1, challenges.size)
            val err = assertFailsWith<IllegalStateException> {
                client.authorize(AuthorizationResponse.SecretText("tx", "1234"))
            }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertNotNull(tokenTxErrStream).assertAbortedEarly(
                MAX_OPENID4VCI_ERROR_RESPONSE_BYTES.toLong(),
                "Token tx_code error",
            )
        }
        tokenTxErrClient.close()

        var tokenPlainErrStream: StreamingByteReadChannel? = null
        val tokenPlainErrClient = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/challenge" -> respond("""{"attestation_challenge":"c"}""", HttpStatusCode.OK)
                "/token" -> respondStreamingBytes(
                    8 * 1024 * 1024L,
                    chunkBytes,
                    status = HttpStatusCode.BadRequest,
                    headers = jsonHeaders,
                ) { tokenPlainErrStream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(tokenPlainErrClient)) {
            val client = newClient(
                tokenPlainErrClient,
                CredentialOffer.PreauthorizedCode("https://issuer.example", "mDL", null, "pre", null),
            )
            assertFailsWith<IllegalStateException> { client.getAuthorizationChallenges() }
            assertNotNull(tokenPlainErrStream).assertAbortedEarly(
                MAX_OPENID4VCI_ERROR_SNIPPET_BYTES.toLong(),
                "Token error",
            )
        }
        tokenPlainErrClient.close()

        // 6. Credential endpoint: 200 > 16 MiB and 400 error snippet bounded
        var cred200Stream: StreamingByteReadChannel? = null
        val cred200Client = HttpClient(MockEngine {
            respondStreamingBytes(
                28 * 1024 * 1024L,
                chunkBytes,
                status = HttpStatusCode.OK,
                headers = jsonHeaders,
            ) { cred200Stream = it }
        })
        withContext(testEnvironment(cred200Client)) {
            val client = newClient(cred200Client).apply {
                token = "access-token"
                tokenExpiration = Clock.System.now() + 10.minutes
            }
            val err = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(KeyBindingInfo.Keyless)
            }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertNotNull(cred200Stream).assertAbortedEarly(
                MAX_OPENID4VCI_CREDENTIAL_RESPONSE_BYTES.toLong(),
                "Credential 200",
            )
        }
        cred200Client.close()

        var cred400Stream: StreamingByteReadChannel? = null
        val cred400Client = HttpClient(MockEngine {
            respondStreamingBytes(
                8 * 1024 * 1024L,
                chunkBytes,
                fillByte = 'E'.code.toByte(),
                status = HttpStatusCode.BadRequest,
                headers = jsonHeaders,
            ) { cred400Stream = it }
        })
        withContext(testEnvironment(cred400Client)) {
            val client = newClient(cred400Client).apply {
                token = "access-token"
                tokenExpiration = Clock.System.now() + 10.minutes
            }
            val err = assertFailsWith<IllegalStateException> {
                client.obtainCredentials(KeyBindingInfo.Keyless)
            }
            assertTrue(err.message.orEmpty().length <= MAX_OPENID4VCI_ERROR_SNIPPET_BYTES + 128)
            assertNotNull(cred400Stream).assertAbortedEarly(
                MAX_OPENID4VCI_ERROR_SNIPPET_BYTES.toLong(),
                "Credential error",
            )
        }
        cred400Client.close()

        // 7. Notification endpoint: non-2xx oversized error snippet bounded without throwing
        var notifErrStream: StreamingByteReadChannel? = null
        val notifClient = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/credential" -> respond(
                    """{"notification_id":"n1","credentials":[{"credential":"YQ"}]}""",
                    HttpStatusCode.OK,
                )
                "/notification" -> respondStreamingBytes(
                    8 * 1024 * 1024L,
                    chunkBytes,
                    status = HttpStatusCode.InternalServerError,
                    headers = jsonHeaders,
                ) { notifErrStream = it }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(notifClient)) {
            val client = newClient(notifClient).apply {
                token = "access-token"
                tokenExpiration = Clock.System.now() + 10.minutes
            }
            client.obtainCredentials(KeyBindingInfo.Keyless)
            client.notifyCredentialResult(CredentialNotificationEvent.ACCEPTED)
            assertNotNull(notifErrStream).assertAbortedEarly(
                MAX_OPENID4VCI_ERROR_SNIPPET_BYTES.toLong(),
                "Notification error",
                requireBytesServed = true,
            )
        }
        notifClient.close()
    }

    @Test
    fun stalledOpenId4VciEndpointsTimeOutWithoutHttpTimeoutPlugin() = runTest {
        val baseIssuerMetadata = Json.parseToJsonElement(
            """
            {
              "credential_issuer": "https://issuer.example",
              "nonce_endpoint": "https://issuer.example/nonce",
              "credential_endpoint": "https://issuer.example/credential",
              "notification_endpoint": "https://issuer.example/notification",
              "credential_configurations_supported": {
                "mDL": {
                  "format": "mso_mdoc",
                  "doctype": "org.iso.18013.5.1.mDL"
                },
                "mDL_bound": {
                  "format": "mso_mdoc",
                  "doctype": "org.iso.18013.5.1.mDL",
                  "proof_types_supported": {
                    "jwt": { "proof_signing_alg_values_supported": ["ES256"] }
                  }
                }
              }
            }
            """.trimIndent()
        ).jsonObject
        val baseAuthMetadata = Json.parseToJsonElement(
            """
            {
              "issuer": "https://issuer.example",
              "challenge_endpoint": "https://issuer.example/challenge",
              "pushed_authorization_request_endpoint": "https://issuer.example/par",
              "authorization_endpoint": "https://issuer.example/auth",
              "token_endpoint": "https://issuer.example/token",
              "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth"]
            }
            """.trimIndent()
        ).jsonObject

        val stalledClient = HttpClient(MockEngine {
            CompletableDeferred<Unit>().await()
            error("unreachable")
        })
        try {
            val issuerConfig = IssuerConfiguration.get(
                url = "https://issuer.example",
                httpClient = stalledClient,
                clientPreferences = clientPreferences,
                credentialIssuerMetadata = baseIssuerMetadata,
            )
            val authConfig = AuthorizationConfiguration.get(
                url = "https://issuer.example",
                clientPreferences = clientPreferences,
                authorizationServerMetadata = baseAuthMetadata,
            )

            // Reject non-finite / sub-millisecond httpTimeout at construction
            for (badTimeout in listOf(Duration.ZERO, (-1).seconds, Duration.INFINITE)) {
                assertFailsWith<IllegalArgumentException> {
                    OpenID4VCIProvisioningClient(
                        clientPreferences = clientPreferences,
                        credentialOffer = CredentialOffer.Grantless("https://issuer.example", "mDL"),
                        issuerConfiguration = issuerConfig,
                        authorizationConfiguration = authConfig,
                        secureArea = secureArea,
                        authorizationData = OpenID4VCIAuthorizationData(
                            issuerUri = "https://issuer.example",
                            configurationId = "mDL",
                            secureAreaId = secureArea.identifier,
                            authorizationServer = null,
                        ),
                        httpTimeout = badTimeout,
                    )
                }
            }

            // 1. Issuer & Authorization metadata discovery time out
            val issuerTimeoutErr = assertFailsWith<IllegalStateException> {
                IssuerConfiguration.get(
                    url = "https://stalled-issuer.example",
                    httpClient = stalledClient,
                    clientPreferences = clientPreferences,
                    httpTimeout = 100.milliseconds,
                )
            }
            assertTrue(issuerTimeoutErr.message.orEmpty().contains("timed out"))

            withContext(testEnvironment(stalledClient)) {
                val asTimeoutErr = assertFailsWith<IllegalStateException> {
                    AuthorizationConfiguration.get(
                        url = "https://stalled-as.example",
                        clientPreferences = clientPreferences,
                        httpTimeout = 100.milliseconds,
                    )
                }
                assertTrue(asTimeoutErr.message.orEmpty().contains("timed out"))

                fun timeoutClient(offer: CredentialOffer) = OpenID4VCIProvisioningClient(
                    clientPreferences = clientPreferences,
                    credentialOffer = offer,
                    issuerConfiguration = issuerConfig,
                    authorizationConfiguration = authConfig,
                    secureArea = secureArea,
                    authorizationData = OpenID4VCIAuthorizationData(
                        issuerUri = "https://issuer.example",
                        configurationId = "mDL",
                        secureAreaId = secureArea.identifier,
                        authorizationServer = null,
                    ),
                    httpTimeout = 100.milliseconds,
                )

                // 2. Nonce endpoint
                val nonceErr = assertFailsWith<IllegalStateException> {
                    timeoutClient(CredentialOffer.Grantless("https://issuer.example", "mDL_bound"))
                        .getKeyBindingChallenge()
                }
                assertTrue(nonceErr.message.orEmpty().contains("timed out"))

                // 3. Challenge endpoint (AuthorizationCode flow)
                val challengeErr = assertFailsWith<IllegalStateException> {
                    timeoutClient(CredentialOffer.AuthorizationCode("https://issuer.example", "mDL", null, null))
                        .getAuthorizationChallenges()
                }
                assertTrue(challengeErr.message.orEmpty().contains("timed out"))

                // 4. Token endpoint (PreauthorizedCode flow without challenge endpoint)
                val noChallengeAuthConfig = AuthorizationConfiguration.get(
                    url = "https://issuer.example",
                    clientPreferences = clientPreferences,
                    authorizationServerMetadata = Json.parseToJsonElement(
                        """
                        {
                          "issuer": "https://issuer.example",
                          "pushed_authorization_request_endpoint": "https://issuer.example/par",
                          "authorization_endpoint": "https://issuer.example/auth",
                          "token_endpoint": "https://issuer.example/token",
                          "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth"]
                        }
                        """.trimIndent()
                    ).jsonObject,
                )
                val parClient = OpenID4VCIProvisioningClient(
                    clientPreferences = clientPreferences,
                    credentialOffer = CredentialOffer.AuthorizationCode("https://issuer.example", "mDL", null, null),
                    issuerConfiguration = issuerConfig,
                    authorizationConfiguration = noChallengeAuthConfig,
                    secureArea = secureArea,
                    authorizationData = OpenID4VCIAuthorizationData(
                        issuerUri = "https://issuer.example",
                        configurationId = "mDL",
                        secureAreaId = secureArea.identifier,
                        authorizationServer = null,
                    ),
                    httpTimeout = 100.milliseconds,
                )
                val parErr = assertFailsWith<IllegalStateException> { parClient.getAuthorizationChallenges() }
                assertTrue(parErr.message.orEmpty().contains("timed out"))

                val tokenClient = OpenID4VCIProvisioningClient(
                    clientPreferences = clientPreferences,
                    credentialOffer = CredentialOffer.PreauthorizedCode(
                        "https://issuer.example", "mDL", null, "pre", null,
                    ),
                    issuerConfiguration = issuerConfig,
                    authorizationConfiguration = noChallengeAuthConfig,
                    secureArea = secureArea,
                    authorizationData = OpenID4VCIAuthorizationData(
                        issuerUri = "https://issuer.example",
                        configurationId = "mDL",
                        secureAreaId = secureArea.identifier,
                        authorizationServer = null,
                    ),
                    httpTimeout = 100.milliseconds,
                )
                val tokenErr = assertFailsWith<IllegalStateException> { tokenClient.getAuthorizationChallenges() }
                assertTrue(tokenErr.message.orEmpty().contains("timed out"))

                // 5. Credential endpoint
                val credClient = timeoutClient(CredentialOffer.Grantless("https://issuer.example", "mDL")).apply {
                    token = "access-token"
                    tokenExpiration = Clock.System.now() + 10.minutes
                }
                val credErr = assertFailsWith<IllegalStateException> {
                    credClient.obtainCredentials(KeyBindingInfo.Keyless)
                }
                assertTrue(credErr.message.orEmpty().contains("timed out"))

                // 6. Outer caller cancellation / timeout propagates as CancellationException (not IllegalStateException)
                withContext(Dispatchers.Default) {
                    val outerErr = assertFailsWith<TimeoutCancellationException> {
                        withTimeout(50.milliseconds) {
                            IssuerConfiguration.get(
                                url = "https://outer-cancelled.example",
                                httpClient = stalledClient,
                                clientPreferences = clientPreferences,
                                httpTimeout = 5.seconds,
                            )
                        }
                    }
                    assertIs<CancellationException>(outerErr)
                }
            }
        } finally {
            stalledClient.close()
        }

        // 7. Stalled notification endpoint times out cleanly without throwing or hanging
        val notifStalledClient = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/credential" -> respond(
                    """{"notification_id":"n1","credentials":[{"credential":"YQ"}]}""",
                    HttpStatusCode.OK,
                )
                "/notification" -> {
                    CompletableDeferred<Unit>().await()
                    error("unreachable")
                }
                else -> error("Unexpected URL: ${request.url}")
            }
        })
        withContext(testEnvironment(notifStalledClient)) {
            val client = OpenID4VCIProvisioningClient(
                clientPreferences = clientPreferences,
                credentialOffer = CredentialOffer.Grantless("https://issuer.example", "mDL"),
                issuerConfiguration = IssuerConfiguration.get(
                    "https://issuer.example", notifStalledClient, clientPreferences, baseIssuerMetadata,
                ),
                authorizationConfiguration = AuthorizationConfiguration.get(
                    "https://issuer.example", clientPreferences, baseAuthMetadata,
                ),
                secureArea = secureArea,
                authorizationData = OpenID4VCIAuthorizationData(
                    "https://issuer.example", "mDL", secureArea.identifier, null,
                ),
                httpTimeout = 100.milliseconds,
            ).apply {
                token = "access-token"
                tokenExpiration = Clock.System.now() + 10.minutes
            }
            client.obtainCredentials(KeyBindingInfo.Keyless)
            client.notifyCredentialResult(CredentialNotificationEvent.ACCEPTED)
        }
        notifStalledClient.close()
    }
}
