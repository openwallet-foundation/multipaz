@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.client.HttpClient
import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPWalletMetadata
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.openid.vp.buildAuthorizationRequest
import org.multipaz.openid.vp.buildVpToken
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.verification.VerifierIdentity
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class OpenId4VpRelayServerTest {
    private class MutableClock(var current: Instant) : Clock {
        override fun now(): Instant = current
    }

    private suspend fun createSigningIdentity(
        now: Instant,
        dnsName: String = "verifier.example.org",
    ): Pair<AsymmetricKey.X509CertifiedExplicit, X509Cert> {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val anonymous = AsymmetricKey.anonymous(key)
        val cert = X509Cert.Builder(
            publicKey = key.publicKey,
            signingKey = anonymous,
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$dnsName"),
            issuer = X500Name.fromName("CN=$dnsName"),
            validFrom = now - 1.minutes,
            validUntil = now + 60.minutes,
        )
            .includeSubjectKeyIdentifier(true)
            .addExtension(
                OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
                false,
                ASN1.encode(
                    ASN1Sequence(
                        listOf(
                            ASN1TaggedObject(
                                ASN1TagClass.CONTEXT_SPECIFIC,
                                ASN1Encoding.PRIMITIVE,
                                2,
                                dnsName.encodeToByteString(),
                            )
                        )
                    )
                ),
            )
            .build()
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = key,
        ) to cert
    }

    private fun buildMdlDcqlQuery(claimName: String): DcqlQuery = DcqlQuery.fromJson(
        buildJsonObject {
            putJsonArray("credentials") {
                addJsonObject {
                    put("id", "mdl")
                    put("format", "mso_mdoc")
                    put(
                        "meta",
                        buildJsonObject {
                            put("doctype_value", "org.iso.18013.5.1.mDL")
                        },
                    )
                    putJsonArray("claims") {
                        addJsonObject {
                            putJsonArray("path") {
                                add("org.iso.18013.5.1")
                                add(claimName)
                            }
                        }
                    }
                }
            }
        }
    )

    private fun withRelayApp(
        clock: Clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L)),
        relayService: OpenId4VpRelayService = OpenId4VpRelayService(
            clock = clock,
            longPollTimeout = 500.milliseconds,
            requestUriPostTimeout = 500.milliseconds,
        ),
        trustedProxies: Set<String> = emptySet(),
        block: suspend ApplicationTestBuilder.(HttpClient, OpenId4VpRelayService) -> Unit,
    ) = testApplication {
        val storage = EphemeralStorage(clock = clock)
        val store = ShortLinkStore.create(storage = storage, clock = clock)
        val readerCaService = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.multipaz.org",
            clock = clock,
            envProvider = { null },
        )
        val annexARelayService = AnnexARelayService(clock = clock)
        application {
            configureToolsRouting(
                store = store,
                readerCaService = readerCaService,
                annexARelayService = annexARelayService,
                openId4VpRelayService = relayService,
                trustedProxies = trustedProxies,
                enableSpaStatic = false,
            )
        }
        block(client, relayService)
    }

    private fun encodeFormParams(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, Charsets.UTF_8)}=${URLEncoder.encode(v, Charsets.UTF_8)}"
        }

    @Test
    fun testGetModeEncryptedDirectPostJwtEndToEnd() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val (signingKey, readerCert) = createSigningIdentity(clock.now())
        val encPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val nonce = "nonce-get-mode-123"
        val state = "state-get-mode-456"
        val dcqlQuery = buildMdlDcqlQuery("given_name")

        withRelayApp(clock = clock) { client, _ ->
            // 1. Browser creates a "get" relay session first to obtain sessionId for response_uri.
            val createResp = client.post("/api/openid4vp/sessions") {
                header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                setBody(
                    Json.encodeToString(
                        CreateOpenId4VpSessionRequest.serializer(),
                        CreateOpenId4VpSessionRequest(mode = OPENID4VP_MODE_GET),
                    )
                )
            }
            assertEquals(HttpStatusCode.Created, createResp.status)
            assertEquals("no-store", createResp.headers[HttpHeaders.CacheControl])
            val session = Json.decodeFromString(CreateOpenId4VpSessionResponse.serializer(), createResp.bodyAsText())

            // Before staging, GET /request is not ready yet.
            assertEquals(HttpStatusCode.NotFound, client.get("/api/openid4vp/s/${session.sessionId}/request").status)

            val responseUri = "https://verifier.example.org/api/openid4vp/s/${session.sessionId}/response"
            val preliminary = buildAuthorizationRequest(
                responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST_JWT,
                nonce = nonce,
                dcqlQuery = dcqlQuery,
            ) {
                creationTime = clock.now()
                addVerifierIdentities(listOf(VerifierIdentity(key = signingKey, clientId = "x509_san_dns:verifier.example.org")))
                this.responseUri = responseUri
                this.state = state
                responseEncryptionKey = encPrivKey.publicKey
                responseEncryptionKeyId = "enc-kid-1"
                clientMetadata = OpenID4VPClientMetadata(
                    encryptedResponseEncValuesSupported = listOf("A128GCM"),
                )
            }
            val initialJwt = requireNotNull(preliminary.requestJwt)

            // Stage Request Object once via PUT (bearer auth required; duplicate PUT rejected with 409).
            assertEquals(
                HttpStatusCode.Unauthorized,
                client.put("/api/openid4vp/sessions/${session.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody(
                        Json.encodeToString(
                            StageOpenId4VpRequestObjectRequest.serializer(),
                            StageOpenId4VpRequestObjectRequest(initialJwt),
                        )
                    )
                }.status,
            )
            assertEquals(
                HttpStatusCode.NoContent,
                client.put("/api/openid4vp/sessions/${session.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                    setBody(
                        Json.encodeToString(
                            StageOpenId4VpRequestObjectRequest.serializer(),
                            StageOpenId4VpRequestObjectRequest(initialJwt),
                        )
                    )
                }.status,
            )
            assertEquals(
                HttpStatusCode.Conflict,
                client.put("/api/openid4vp/sessions/${session.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                    setBody(
                        Json.encodeToString(
                            StageOpenId4VpRequestObjectRequest.serializer(),
                            StageOpenId4VpRequestObjectRequest(initialJwt),
                        )
                    )
                }.status,
            )

            // Wallet fetches GET /request
            val getReqResp = client.get("/api/openid4vp/s/${session.sessionId}/request")
            assertEquals(HttpStatusCode.OK, getReqResp.status)
            assertEquals("application/oauth-authz-req+jwt", getReqResp.headers[HttpHeaders.ContentType]?.substringBefore(';'))
            val fetchedJwt = getReqResp.bodyAsText()
            assertEquals(initialJwt, fetchedJwt)

            // Wallet parses & verifies signature
            val walletParsedReq = AuthorizationRequest.fromJwt(fetchedJwt)
            val verifiedIdentities = walletParsedReq.verifySignatures(
                atTime = clock.now(),
                expectedClientId = "x509_san_dns:verifier.example.org",
            )
            assertEquals(1, verifiedIdentities.size)
            assertEquals(readerCert, verifiedIdentities.single().certChain?.certificates?.firstOrNull())
            assertEquals("x509_san_dns:verifier.example.org", walletParsedReq.clientId)

            // Wallet prepares encrypted direct_post.jwt submission
            val transcript = walletParsedReq.computeSessionTranscript()
            val devResp = buildDeviceResponse(
                sessionTranscript = transcript,
                status = DeviceResponse.STATUS_OK,
            ) {}
            val vpToken = buildVpToken {
                addDeviceResponse("mdl", devResp)
            }
            val walletAuthResp = AuthorizationResponse.Success(
                vpToken = vpToken,
                state = state,
            )
            val directPostParams = walletAuthResp.toEncryptedDirectPostParams(
                authorizationRequest = walletParsedReq,
            )

            // Wallet posts to response_uri -> MUST return immediate 200 {} before browser even polls!
            val postResp = client.post("/api/openid4vp/s/${session.sessionId}/response") {
                header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                setBody(encodeFormParams(directPostParams))
            }
            assertEquals(HttpStatusCode.OK, postResp.status)
            assertEquals("{}", postResp.bodyAsText())

            // Browser polls -> receives buffered direct_post_response
            val pollResp = client.get("/api/openid4vp/sessions/${session.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
            }
            assertEquals(HttpStatusCode.OK, pollResp.status)
            val pollBody = Json.decodeFromString(OpenId4VpPollResponse.serializer(), pollResp.bodyAsText())
            val event = assertNotNull(pollBody.event)
            assertEquals(OPENID4VP_EVENT_DIRECT_POST_RESPONSE, event.kind)

            val parsedResp = AuthorizationResponse.fromDirectPostParams(
                params = event.responseParams,
                authorizationRequest = preliminary,
                responseEncryptionKey = AsymmetricKey.anonymous(encPrivKey),
                requireApv = true,
            )
            val success = assertIs<AuthorizationResponse.Success>(parsedResp)
            assertEquals(state, success.state)
            assertTrue(success.vpToken.presentations.containsKey("mdl"))

            // Delete closes session cleanly
            val deleteResp = client.delete("/api/openid4vp/sessions/${session.sessionId}") {
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
            }
            assertEquals(HttpStatusCode.NoContent, deleteResp.status)
            assertEquals(
                HttpStatusCode.NotFound,
                client.get("/api/openid4vp/s/${session.sessionId}/request").status,
            )
        }
    }

    @Test
    fun testPostModeRequestUriNegotiationAndErrorPaths() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val (signingKey, readerCert) = createSigningIdentity(clock.now())
        val nonce = "nonce-post-mode-789"
        val dcqlQuery = buildMdlDcqlQuery("family_name")
        val verifierIdentity = VerifierIdentity(key = signingKey, clientId = "x509_san_dns:verifier.example.org")

        withRelayApp(clock = clock) { client, _ ->
            val createResp = client.post("/api/openid4vp/sessions") {
                header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                setBody(
                    Json.encodeToString(
                        CreateOpenId4VpSessionRequest.serializer(),
                        CreateOpenId4VpSessionRequest(mode = OPENID4VP_MODE_POST),
                    )
                )
            }
            assertEquals(HttpStatusCode.Created, createResp.status)
            val session = Json.decodeFromString(CreateOpenId4VpSessionResponse.serializer(), createResp.bodyAsText())

            // GET /request is disallowed in POST mode
            val getResp = client.get("/api/openid4vp/s/${session.sessionId}/request")
            assertEquals(HttpStatusCode.MethodNotAllowed, getResp.status)
            assertEquals("POST", getResp.headers[HttpHeaders.Allow])

            val responseUri = "https://verifier.example.org/api/openid4vp/s/${session.sessionId}/response"
            val templateReq = buildAuthorizationRequest(
                responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
                nonce = nonce,
                dcqlQuery = dcqlQuery,
            ) {
                creationTime = clock.now()
                addVerifierIdentities(listOf(verifierIdentity))
                this.responseUri = responseUri
            }

            coroutineScope {
                val walletJob = async {
                    val walletMeta = OpenID4VPWalletMetadata().toJson().toString()
                    val walletReqResp = client.post("/api/openid4vp/s/${session.sessionId}/request") {
                        header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                        setBody(
                            encodeFormParams(
                                mapOf(
                                    "wallet_metadata" to walletMeta,
                                    "wallet_nonce" to "wallet-fresh-nonce-1",
                                )
                            )
                        )
                    }
                    assertEquals(HttpStatusCode.OK, walletReqResp.status)
                    assertEquals(
                        "application/oauth-authz-req+jwt",
                        walletReqResp.headers[HttpHeaders.ContentType]?.substringBefore(';'),
                    )
                    val signedReq = AuthorizationRequest.fromJwt(walletReqResp.bodyAsText())
                    val verified = signedReq.verifySignatures(
                        atTime = clock.now(),
                        expectedClientId = "x509_san_dns:verifier.example.org",
                        expectedWalletNonce = "wallet-fresh-nonce-1",
                    )
                    assertEquals(readerCert, verified.single().certChain?.certificates?.firstOrNull())
                    assertEquals("wallet-fresh-nonce-1", signedReq.walletNonce)

                    // Wallet submits Section 8.5 error response cleanly
                    val walletErrPost = client.post("/api/openid4vp/s/${session.sessionId}/response") {
                        header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                        setBody(
                            encodeFormParams(
                                mapOf(
                                    "error" to "access_denied",
                                    "error_description" to "User declined consent",
                                )
                            )
                        )
                    }
                    assertEquals(HttpStatusCode.OK, walletErrPost.status)
                    assertEquals("{}", walletErrPost.bodyAsText())
                }

                // Browser receives request_uri_post event
                val poll1 = Json.decodeFromString(
                    OpenId4VpPollResponse.serializer(),
                    client.get("/api/openid4vp/sessions/${session.sessionId}/poll") {
                        header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                    }.bodyAsText(),
                )
                val postEvent = assertNotNull(poll1.event)
                assertEquals(OPENID4VP_EVENT_REQUEST_URI_POST, postEvent.kind)
                assertEquals("wallet-fresh-nonce-1", postEvent.walletNonce)

                val tailoredReq = templateReq.forRequestUriPost(
                    verifierIdentity = verifierIdentity,
                    postedData = postEvent.rawPostParams,
                    creationTime = clock.now(),
                )
                val replyResp = client.post("/api/openid4vp/sessions/${session.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                    setBody(
                        Json.encodeToString(
                            OpenId4VpRespondRequestUriRequest.serializer(),
                            OpenId4VpRespondRequestUriRequest(
                                eventId = postEvent.eventId,
                                requestJwt = requireNotNull(tailoredReq.requestJwt),
                            ),
                        )
                    )
                }
                assertEquals(HttpStatusCode.NoContent, replyResp.status)
                walletJob.await()

                // Browser polls direct_post error response
                val poll2 = Json.decodeFromString(
                    OpenId4VpPollResponse.serializer(),
                    client.get("/api/openid4vp/sessions/${session.sessionId}/poll") {
                        header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                    }.bodyAsText(),
                )
                val errEvent = assertNotNull(poll2.event)
                val parsedErr = AuthorizationResponse.fromDirectPostParams(
                    params = errEvent.responseParams,
                    authorizationRequest = tailoredReq,
                )
                val errorResult = assertIs<AuthorizationResponse.Error>(parsedErr)
                assertEquals("access_denied", errorResult.error)
                assertEquals("User declined consent", errorResult.errorDescription)
            }

            // Also verify request_uri POST negotiation returning explicit error JSON to wallet -> 400 Bad Request
            coroutineScope {
                val errWalletJob = async {
                    client.post("/api/openid4vp/s/${session.sessionId}/request") {
                        header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                        setBody("wallet_nonce=bad-meta")
                    }
                }
                val pollErr = Json.decodeFromString(
                    OpenId4VpPollResponse.serializer(),
                    client.get("/api/openid4vp/sessions/${session.sessionId}/poll") {
                        header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                    }.bodyAsText(),
                )
                val postEvt = assertNotNull(pollErr.event)
                assertEquals(
                    HttpStatusCode.NoContent,
                    client.post("/api/openid4vp/sessions/${session.sessionId}/request-object") {
                        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                        setBody(
                            Json.encodeToString(
                                OpenId4VpRespondRequestUriRequest.serializer(),
                                OpenId4VpRespondRequestUriRequest(
                                    eventId = postEvt.eventId,
                                    error = "invalid_wallet_metadata",
                                    errorDescription = "Incompatible wallet algorithms",
                                ),
                            )
                        )
                    }.status,
                )
                val walletErrResp = errWalletJob.await()
                assertEquals(HttpStatusCode.BadRequest, walletErrResp.status)
                val errJson = Json.parseToJsonElement(walletErrResp.bodyAsText()).jsonObject
                assertEquals("invalid_wallet_metadata", errJson["error"]?.jsonPrimitive?.content)
                assertEquals("Incompatible wallet algorithms", errJson["error_description"]?.jsonPrimitive?.content)
            }
        }
    }

    @Test
    fun testByValueModeDisallowsRequestUriEndpointsAndAllowsDirectPost() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        withRelayApp(clock = clock) { client, _ ->
            val createResp = client.post("/api/openid4vp/sessions") {
                header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                setBody(
                    Json.encodeToString(
                        CreateOpenId4VpSessionRequest.serializer(),
                        CreateOpenId4VpSessionRequest(mode = OPENID4VP_MODE_BY_VALUE),
                    )
                )
            }
            assertEquals(HttpStatusCode.Created, createResp.status)
            val session = Json.decodeFromString(CreateOpenId4VpSessionResponse.serializer(), createResp.bodyAsText())

            assertEquals(
                HttpStatusCode.MethodNotAllowed,
                client.get("/api/openid4vp/s/${session.sessionId}/request").status,
            )
            assertEquals(
                HttpStatusCode.MethodNotAllowed,
                client.post("/api/openid4vp/s/${session.sessionId}/request") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("wallet_nonce=abc")
                }.status,
            )

            val respPost = client.post("/api/openid4vp/s/${session.sessionId}/response") {
                header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                setBody("vp_token=opaque-payload&state=s1")
            }
            assertEquals(HttpStatusCode.OK, respPost.status)

            val poll = Json.decodeFromString(
                OpenId4VpPollResponse.serializer(),
                client.get("/api/openid4vp/sessions/${session.sessionId}/poll") {
                    header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                }.bodyAsText(),
            )
            assertEquals(OPENID4VP_EVENT_DIRECT_POST_RESPONSE, poll.event?.kind)
            assertEquals("opaque-payload", poll.event?.responseParams?.get("vp_token"))
        }
    }

    @Test
    fun testSecurityValidationAuthLimitsPayloadSizeAndExpiry() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val jwt = "eyJhbGciOiJFUzI1NiJ9.eyJub25jZSI6IjEyMyJ9.c2ln"
        withRelayApp(clock = clock, trustedProxies = setOf("localhost", "127.0.0.1")) { client, relay ->
            // Invalid mode / non-JWT requestJwt / unexpected JWT for by_value
            assertEquals(
                HttpStatusCode.BadRequest,
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"get","requestJwt":"<script>alert(1)</script>"}""")
                }.status,
            )
            assertEquals(
                HttpStatusCode.BadRequest,
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"by_value","requestJwt":"$jwt"}""")
                }.status,
            )

            // Valid GET session
            val session = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"get","requestJwt":"$jwt"}""")
                }.bodyAsText(),
            )

            // Auth checks on browser endpoints
            assertEquals(
                HttpStatusCode.Unauthorized,
                client.get("/api/openid4vp/sessions/${session.sessionId}/poll").status,
            )
            assertEquals(
                HttpStatusCode.Unauthorized,
                client.get("/api/openid4vp/sessions/${session.sessionId}/poll") {
                    header(HttpHeaders.Authorization, "Bearer wrong-token")
                }.status,
            )
            assertEquals(
                HttpStatusCode.Unauthorized,
                client.delete("/api/openid4vp/sessions/${session.sessionId}") {
                    header(HttpHeaders.Authorization, "Bearer wrong-token")
                }.status,
            )

            // Wrong Content-Type rejected with 415
            assertEquals(
                HttpStatusCode.UnsupportedMediaType,
                client.post("/api/openid4vp/s/${session.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"vp_token":"x"}""")
                }.status,
            )

            // Duplicate form parameter rejected with 400
            assertEquals(
                HttpStatusCode.BadRequest,
                client.post("/api/openid4vp/s/${session.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("vp_token=one&vp_token=two")
                }.status,
            )

            // Malformed percent-encoding rejected with 400
            assertEquals(
                HttpStatusCode.BadRequest,
                client.post("/api/openid4vp/s/${session.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("vp_token=%ZZ")
                }.status,
            )

            // Unrecognized form payload rejected with 400
            assertEquals(
                HttpStatusCode.BadRequest,
                client.post("/api/openid4vp/s/${session.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("state=only-state")
                }.status,
            )

            // Oversized request_uri POST body (> 48 KiB) rejected with 413 Payload Too Large
            val postSession = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"post"}""")
                }.bodyAsText(),
            )
            assertEquals(
                HttpStatusCode.PayloadTooLarge,
                client.post("/api/openid4vp/s/${postSession.sessionId}/request") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("wallet_nonce=" + "a".repeat(50 * 1024))
                }.status,
            )

            // Advance clock past TTL -> session expires cleanly
            clock.current += 6.minutes
            assertEquals(
                HttpStatusCode.NotFound,
                client.get("/api/openid4vp/s/${session.sessionId}/request").status,
            )
            assertEquals(0, relay.activeSessionCount())

            // Per-IP rate limit (60/min)
            repeat(60) {
                val r = client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header("X-Forwarded-For", "198.51.100.77")
                    setBody("""{"mode":"by_value"}""")
                }
                assertEquals(HttpStatusCode.Created, r.status)
            }
            val limited = client.post("/api/openid4vp/sessions") {
                header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                header("X-Forwarded-For", "198.51.100.77")
                setBody("""{"mode":"by_value"}""")
            }
            assertEquals(HttpStatusCode.TooManyRequests, limited.status)
            assertEquals("60", limited.headers[HttpHeaders.RetryAfter])
        }
    }

    @Test
    fun testPollCancellationPreservesQueuedWalletEvent() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val relay = OpenId4VpRelayService(
            clock = clock,
            longPollTimeout = 500.milliseconds,
            requestUriPostTimeout = 500.milliseconds,
        )
        val created = assertIs<OpenId4VpRelayService.CreateSessionResult.Created>(
            relay.createSession("127.0.0.1", CreateOpenId4VpSessionRequest(mode = OPENID4VP_MODE_BY_VALUE))
        ).response

        val pollJob = launch {
            relay.pollSession(created.sessionId, created.browserToken)
        }
        testScheduler.runCurrent()

        assertIs<OpenId4VpRelayService.WalletDirectPostResult.Accepted>(
            relay.postWalletResponse(created.sessionId, mapOf("vp_token" to "preserved"))
        )
        pollJob.cancel()
        pollJob.join()

        val recovered = assertIs<OpenId4VpRelayService.BrowserPollResult.Ok>(
            relay.pollSession(created.sessionId, created.browserToken)
        )
        assertEquals("preserved", recovered.body.event?.responseParams?.get("vp_token"))
    }

    @Test
    fun testPreAuthChecksBeforeReadingBodiesRejectsEmptySigJwtAndBoundsIpBuckets() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val validJwt = "eyJhbGciOiJFUzI1NiJ9.eyJub25jZSI6IjEyMyJ9.c2ln"
        val algNoneJwt = "eyJhbGciOiJub25lIn0.eyJub25jZSI6IjEyMyJ9."

        // 1. Pre-auth / pre-session / mode checks must reject BEFORE reading oversized bodies,
        //    and empty-signature compact JWTs (alg: none) must be rejected everywhere.
        withRelayApp(clock = clock) { client, _ ->
            val getSession = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"get"}""")
                }.bodyAsText(),
            )
            val byValSession = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"by_value"}""")
                }.bodyAsText(),
            )
            val postSession = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"post"}""")
                }.bodyAsText(),
            )

            // Unknown sessions with huge bodies -> 404 (not 413)
            val hugeForm = "vp_token=" + "a".repeat(2 * 1024 * 1024 + 512)
            assertEquals(
                HttpStatusCode.NotFound,
                client.post("/api/openid4vp/s/unknown_session_1234/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody(hugeForm)
                }.status,
            )
            val hugePostReq = "wallet_nonce=" + "a".repeat(52 * 1024)
            assertEquals(
                HttpStatusCode.NotFound,
                client.post("/api/openid4vp/s/unknown_session_1234/request") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody(hugePostReq)
                }.status,
            )

            // Disallowed mode with huge body -> 405 MethodNotAllowed (not 413)
            assertEquals(
                HttpStatusCode.MethodNotAllowed,
                client.post("/api/openid4vp/s/${getSession.sessionId}/request") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody(hugePostReq)
                }.status,
            )
            assertEquals(
                HttpStatusCode.MethodNotAllowed,
                client.post("/api/openid4vp/s/${byValSession.sessionId}/request") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody(hugePostReq)
                }.status,
            )

            // Invalid bearer / unknown session on PUT/POST request-object with >68 KiB body -> 401/404 (not 413)
            val hugeStageJson = """{"requestJwt":"$validJwt","pad":"${"x".repeat(70 * 1024)}"}"""
            assertEquals(
                HttpStatusCode.Unauthorized,
                client.put("/api/openid4vp/sessions/${getSession.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer wrong-token")
                    setBody(hugeStageJson)
                }.status,
            )
            assertEquals(
                HttpStatusCode.NotFound,
                client.put("/api/openid4vp/sessions/unknown_session_1234/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer any-token")
                    setBody(hugeStageJson)
                }.status,
            )
            assertEquals(
                HttpStatusCode.Unauthorized,
                client.post("/api/openid4vp/sessions/${postSession.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer wrong-token")
                    setBody("""{"eventId":"evt1","requestJwt":"$validJwt","pad":"${"x".repeat(70 * 1024)}"}""")
                }.status,
            )

            // F3: empty-signature compact JWT rejected on create, PUT /request-object, and POST /request-object
            assertEquals(
                HttpStatusCode.BadRequest,
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"get","requestJwt":"$algNoneJwt"}""")
                }.status,
            )
            assertEquals(
                HttpStatusCode.BadRequest,
                client.put("/api/openid4vp/sessions/${getSession.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer ${getSession.browserToken}")
                    setBody("""{"requestJwt":"$algNoneJwt"}""")
                }.status,
            )
            coroutineScope {
                val postJob = async {
                    client.post("/api/openid4vp/s/${postSession.sessionId}/request") {
                        header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                        setBody("wallet_nonce=n1")
                    }
                }
                val pollEvt = Json.decodeFromString(
                    OpenId4VpPollResponse.serializer(),
                    client.get("/api/openid4vp/sessions/${postSession.sessionId}/poll") {
                        header(HttpHeaders.Authorization, "Bearer ${postSession.browserToken}")
                    }.bodyAsText(),
                ).event!!
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.post("/api/openid4vp/sessions/${postSession.sessionId}/request-object") {
                        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        header(HttpHeaders.Authorization, "Bearer ${postSession.browserToken}")
                        setBody(
                            Json.encodeToString(
                                OpenId4VpRespondRequestUriRequest.serializer(),
                                OpenId4VpRespondRequestUriRequest(
                                    eventId = pollEvt.eventId,
                                    requestJwt = algNoneJwt,
                                ),
                            )
                        )
                    }.status,
                )
                // Cleanly resolve waiter with valid JWT so postJob terminates fast
                assertEquals(
                    HttpStatusCode.NoContent,
                    client.post("/api/openid4vp/sessions/${postSession.sessionId}/request-object") {
                        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        header(HttpHeaders.Authorization, "Bearer ${postSession.browserToken}")
                        setBody(
                            Json.encodeToString(
                                OpenId4VpRespondRequestUriRequest.serializer(),
                                OpenId4VpRespondRequestUriRequest(
                                    eventId = pollEvt.eventId,
                                    requestJwt = validJwt,
                                ),
                            )
                        )
                    }.status,
                )
                assertEquals(HttpStatusCode.OK, postJob.await().status)
            }
        }

        // 2. Global memory cap enforced via pre-read buffer reservations
        val tightRelay = OpenId4VpRelayService(
            clock = clock,
            longPollTimeout = 200.milliseconds,
            requestUriPostTimeout = 200.milliseconds,
            maxTotalBufferedBytes = 100 * 1024L,
            maxFormBodyBytes = 40 * 1024,
        )
        withRelayApp(clock = clock, relayService = tightRelay) { client, relay ->
            val s1 = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"get"}""")
                }.bodyAsText(),
            )
            val s2 = Json.decodeFromString(
                CreateOpenId4VpSessionResponse.serializer(),
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"post"}""")
                }.bodyAsText(),
            )
            // Reserve 40 KiB during response upload -> accepted (only ~36 bytes committed afterwards)
            assertEquals(
                HttpStatusCode.OK,
                client.post("/api/openid4vp/s/${s1.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("vp_token=ok1")
                }.status,
            )
            // Queue a large 65 KiB event so buffered bytes rise above 65 KiB (< 35 KiB remaining < 40 KiB maxFormBodyBytes)
            assertIs<OpenId4VpRelayService.WalletDirectPostResult.Accepted>(
                relay.postWalletResponse(s1.sessionId, mapOf("vp_token" to "x".repeat(65 * 1024)))
            )
            // /response reservation (40 KiB) exceeds 100 KiB cap -> 429 queue_full
            assertEquals(
                HttpStatusCode.TooManyRequests,
                client.post("/api/openid4vp/s/${s2.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("vp_token=blocked")
                }.status,
            )
            // /request reservation (48 KiB) exceeds 100 KiB cap -> 429 queue_full
            assertEquals(
                HttpStatusCode.TooManyRequests,
                client.post("/api/openid4vp/s/${s2.sessionId}/request") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("wallet_nonce=blocked")
                }.status,
            )
            // POST /sessions reservation (68 KiB) exceeds 100 KiB cap -> 503 server_busy
            assertEquals(
                HttpStatusCode.ServiceUnavailable,
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    setBody("""{"mode":"by_value"}""")
                }.status,
            )
            // PUT /request-object reservation (68 KiB) exceeds 100 KiB cap -> 503 server_busy
            assertEquals(
                HttpStatusCode.ServiceUnavailable,
                client.put("/api/openid4vp/sessions/${s1.sessionId}/request-object") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header(HttpHeaders.Authorization, "Bearer ${s1.browserToken}")
                    setBody("""{"requestJwt":"$validJwt"}""")
                }.status,
            )
            // Deleting s1 releases buffer so s2 succeeds cleanly
            assertEquals(
                HttpStatusCode.NoContent,
                client.delete("/api/openid4vp/sessions/${s1.sessionId}") {
                    header(HttpHeaders.Authorization, "Bearer ${s1.browserToken}")
                }.status,
            )
            assertEquals(
                HttpStatusCode.OK,
                client.post("/api/openid4vp/s/${s2.sessionId}/response") {
                    header(HttpHeaders.ContentType, ContentType.Application.FormUrlEncoded.toString())
                    setBody("vp_token=ok_after_free")
                }.status,
            )
        }

        // 3. Per-IP bucket eviction evicts oldest idle IP while preserving active 60/min rate-limited IP
        val ipBoundRelay = OpenId4VpRelayService(
            clock = clock,
            maxTrackedIps = 4,
        )
        withRelayApp(
            clock = clock,
            relayService = ipBoundRelay,
            trustedProxies = setOf("localhost", "127.0.0.1"),
        ) { client, _ ->
            for (ip in listOf("198.51.100.2", "198.51.100.3", "198.51.100.4")) {
                assertEquals(
                    HttpStatusCode.Created,
                    client.post("/api/openid4vp/sessions") {
                        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        header("X-Forwarded-For", ip)
                        setBody("""{"mode":"by_value"}""")
                    }.status,
                )
            }
            clock.current += 1.seconds
            repeat(60) {
                assertEquals(
                    HttpStatusCode.Created,
                    client.post("/api/openid4vp/sessions") {
                        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        header("X-Forwarded-For", "198.51.100.1")
                        setBody("""{"mode":"by_value"}""")
                    }.status,
                )
            }
            clock.current += 1.seconds
            // Creating from .5 evicts one of the earlier idle IPs, NOT the active attacker .1
            assertEquals(
                HttpStatusCode.Created,
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header("X-Forwarded-For", "198.51.100.5")
                    setBody("""{"mode":"by_value"}""")
                }.status,
            )
            assertEquals(
                HttpStatusCode.TooManyRequests,
                client.post("/api/openid4vp/sessions") {
                    header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    header("X-Forwarded-For", "198.51.100.1")
                    setBody("""{"mode":"by_value"}""")
                }.status,
            )
        }
    }
}
