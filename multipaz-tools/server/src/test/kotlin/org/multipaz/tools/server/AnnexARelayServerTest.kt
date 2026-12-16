@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.server.testing.testApplication
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.Constants
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class AnnexARelayServerTest {

    private class MutableClock(var current: Instant) : Clock {
        override fun now(): Instant = current
        fun advanceBy(duration: Duration) {
            current += duration
        }
    }

    @Test
    fun testFullConcurrentAnnexAHandshakeWithSessionEncryption() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val shortLinkStore = ShortLinkStore.create(storage = storage, clock = clock)
        val readerCaService = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.multipaz.org",
            clock = clock,
            envProvider = { null },
        )
        val relayService = AnnexARelayService(
            clock = clock,
            pollTimeout = 2.minutes,
            walletWaitTimeout = 2.minutes,
        )

        application {
            configureToolsRouting(
                store = shortLinkStore,
                readerCaService = readerCaService,
                annexARelayService = relayService,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }

        // 1. Reader prepares certified P-384 signing key and creates an Annex A session
        val readerAuthPrivKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val encodedPub = Cbor.encode(readerAuthPrivKey.publicKey.toCoseKey().toDataItem()).toBase64Url()
        val certifyResp = client.post("/api/verifier/certify-keys") {
            contentTypeJson()
            setBody(
                Json.encodeToString(
                    CertifyKeysRequest.serializer(),
                    CertifyKeysRequest("p384", listOf(encodedPub))
                )
            )
        }
        assertEquals(HttpStatusCode.OK, certifyResp.status)
        val certifyParsed = Json.decodeFromString(CertifyKeysResponse.serializer(), certifyResp.bodyAsText())
        val readerAuthKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(
                certifyParsed.certChains.single().map { X509Cert(it.fromBase64Url()) }
            ),
            privateKey = readerAuthPrivKey,
            algorithm = Algorithm.ESP384,
        )

        val createResp = client.post("/api/annex-a/sessions")
        assertEquals(HttpStatusCode.Created, createResp.status)
        val session = Json.decodeFromString(CreateAnnexASessionResponse.serializer(), createResp.bodyAsText())

        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerUrl = "https://tools.multipaz.org/api/annex-a/s/${session.sessionId}"
        val readerEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
            addConnectionMethod(MdocConnectionMethod.Http(uri = readerUrl))
        }
        val encodedReaderEngagement = Cbor.encode(readerEngagement.toDataItem())
        val launchUri = "mdoc://${encodedReaderEngagement.toBase64Url()}"

        // 2. Concurrent wallet and browser coroutines (mirrors Multipaz uriSchemePresentment Annex A)
        coroutineScope {
            val walletJob = async {
                val encodedPart = launchUri.removePrefix("mdoc://").fromBase64Url()
                val walletParsedEngagement = DeviceEngagement.fromDataItem(Cbor.decode(encodedPart))
                val httpMethod = walletParsedEngagement.connectionMethods
                    .filterIsInstance<MdocConnectionMethod.Http>()
                    .single()
                assertEquals(readerUrl, httpMethod.uri)
                val endpointPath = "/api/annex-a/s/${session.sessionId}"

                val eDeviceKey = Crypto.createEcPrivateKey(walletParsedEngagement.eDeviceKey.curve)
                val deviceEngagement = buildDeviceEngagement(eDeviceKey = eDeviceKey.publicKey) {}
                val deviceEngagementBytesDataItem = Tagged(
                    tagNumber = Tagged.ENCODED_CBOR,
                    taggedItem = Bstr(Cbor.encode(deviceEngagement.toDataItem()))
                )
                val deviceEngagementMessage = SessionEncryption.encodeDeviceEngagementMessage(
                    Cbor.encode(deviceEngagement.toDataItem()).toByteArray()
                )
                val handover = ReaderEngagement.computeHandover(encodedPart.toByteArray())
                val sessionTranscript = buildCborArray {
                    add(deviceEngagementBytesDataItem)
                    add(Cbor.decode(walletParsedEngagement.eDeviceKeyBytes))
                    add(handover)
                }
                val walletSessionEncryption = SessionEncryption(
                    role = MdocRole.MDOC,
                    eSelfKey = eDeviceKey,
                    remotePublicKey = walletParsedEngagement.eDeviceKey,
                    encodedSessionTranscript = Cbor.encode(sessionTranscript).toByteArray(),
                )

                val step1Resp = client.post(endpointPath) {
                    header(HttpHeaders.ContentType, "application/cbor")
                    setBody(deviceEngagementMessage)
                }
                assertEquals(HttpStatusCode.OK, step1Resp.status)

                val (decryptedReqBytes, reqStatus) = walletSessionEncryption.decryptMessage(step1Resp.bodyAsBytes())
                assertEquals(null, reqStatus)
                assertNotNull(decryptedReqBytes)
                val parsedReq = DeviceRequest.fromDataItem(Cbor.decode(ByteString(decryptedReqBytes)))
                parsedReq.verifyReaderAuthentication(sessionTranscript = sessionTranscript, atTime = clock.now())
                assertEquals("org.iso.18013.5.1.mDL", parsedReq.docRequests.single().docType)

                val devResp = buildDeviceResponse(
                    sessionTranscript = sessionTranscript,
                    status = DeviceResponse.STATUS_OK,
                ) {}
                val encryptedDevResp = walletSessionEncryption.encryptMessage(
                    messagePlaintext = Cbor.encode(devResp.toDataItem()).toByteArray(),
                    statusCode = null,
                )
                val step2Resp = client.post(endpointPath) {
                    header(HttpHeaders.ContentType, "application/cbor")
                    setBody(encryptedDevResp)
                }
                assertEquals(HttpStatusCode.OK, step2Resp.status)
                val (termData, termStatus) = walletSessionEncryption.decryptMessage(step2Resp.bodyAsBytes())
                assertEquals(null, termData)
                assertEquals(Constants.SESSION_DATA_STATUS_SESSION_TERMINATION, termStatus)
            }

            // 3. Browser reader flow
            val poll1Resp = client.get("/api/annex-a/sessions/${session.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
            }
            assertEquals(HttpStatusCode.OK, poll1Resp.status)
            val poll1Msg = Json.decodeFromString(AnnexAWalletMessageResponse.serializer(), poll1Resp.bodyAsText())
            assertEquals(1, poll1Msg.step)

            val devEngagementBytes = SessionEncryption.getDeviceEngagementBytes(poll1Msg.payloadBase64Url.fromBase64Url().toByteArray())
            val decodedDevEngagement = DeviceEngagement.fromDataItem(Cbor.decode(ByteString(devEngagementBytes)))
            val browserTranscript = buildCborArray {
                add(Tagged(Tagged.ENCODED_CBOR, Bstr(ByteString(devEngagementBytes))))
                add(Cbor.decode(readerEngagement.eReaderKeyBytes!!))
                add(ReaderEngagement.computeHandover(encodedReaderEngagement.toByteArray()))
            }
            val browserSessionEncryption = SessionEncryption(
                role = MdocRole.MDOC_READER,
                eSelfKey = eReaderKey,
                remotePublicKey = decodedDevEngagement.eDeviceKey,
                encodedSessionTranscript = Cbor.encode(browserTranscript).toByteArray(),
            ).apply {
                setSendSessionEstablishment(false)
            }

            val deviceRequest = buildDeviceRequest(
                sessionTranscript = browserTranscript,
                deviceRequestInfo = DeviceRequestInfo.fromValues(
                    useCases = listOf(
                        UseCase(
                            mandatory = true,
                            documentSets = listOf(DocumentSet(listOf(0))),
                            purposeHints = emptyMap(),
                        )
                    )
                ),
            ) {
                addDocRequest(
                    docType = "org.iso.18013.5.1.mDL",
                    nameSpaces = mapOf("org.iso.18013.5.1" to mapOf("given_name" to false)),
                )
                addReaderAuthAll(readerAuthKey)
            }
            val encryptedReq = browserSessionEncryption.encryptMessage(
                messagePlaintext = Cbor.encode(deviceRequest.toDataItem()).toByteArray(),
                statusCode = null,
            )
            val reply1Resp = client.post("/api/annex-a/sessions/${session.sessionId}/reply") {
                contentTypeJson()
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                setBody(
                    Json.encodeToString(
                        AnnexAReplyRequest.serializer(),
                        AnnexAReplyRequest(step = 1, payloadBase64Url = ByteString(encryptedReq).toBase64Url())
                    )
                )
            }
            assertEquals(HttpStatusCode.NoContent, reply1Resp.status)

            val poll2Resp = client.get("/api/annex-a/sessions/${session.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
            }
            assertEquals(HttpStatusCode.OK, poll2Resp.status)
            val poll2Msg = Json.decodeFromString(AnnexAWalletMessageResponse.serializer(), poll2Resp.bodyAsText())
            assertEquals(2, poll2Msg.step)

            val (decryptedRespBytes, respStatus) = browserSessionEncryption.decryptMessage(
                poll2Msg.payloadBase64Url.fromBase64Url().toByteArray()
            )
            assertEquals(null, respStatus)
            assertNotNull(decryptedRespBytes)
            val parsedDevResp = DeviceResponse.fromDataItem(Cbor.decode(ByteString(decryptedRespBytes)))
            parsedDevResp.verify(sessionTranscript = browserTranscript, deviceRequest = deviceRequest, atTime = clock.now())
            assertEquals(DeviceResponse.STATUS_OK, parsedDevResp.status)

            val termMsg = browserSessionEncryption.encryptMessage(
                messagePlaintext = null,
                statusCode = Constants.SESSION_DATA_STATUS_SESSION_TERMINATION,
            )
            val reply2Resp = client.post("/api/annex-a/sessions/${session.sessionId}/reply") {
                contentTypeJson()
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
                setBody(
                    Json.encodeToString(
                        AnnexAReplyRequest.serializer(),
                        AnnexAReplyRequest(step = 2, payloadBase64Url = ByteString(termMsg).toBase64Url())
                    )
                )
            }
            assertEquals(HttpStatusCode.NoContent, reply2Resp.status)

            walletJob.await()
        }

        // Session should be cleaned up once step 2 finishes
        assertEquals(
            HttpStatusCode.NotFound,
            client.get("/api/annex-a/sessions/${session.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer ${session.browserToken}")
            }.status
        )
    }

    @Test
    fun testPollTimeoutBadAuthWrongStepAndOversizedBodies() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val relayService = AnnexARelayService(
            clock = clock,
            maxSessions = 25,
            pollTimeout = 50.milliseconds,
            walletWaitTimeout = 200.milliseconds,
        )
        application {
            configureAnnexARelayRouting(annexARelayService = relayService, trustedProxies = emptySet())
        }

        val s = Json.decodeFromString(
            CreateAnnexASessionResponse.serializer(),
            client.post("/api/annex-a/sessions").bodyAsText()
        )

        // Poll timeout returns 204
        assertEquals(
            HttpStatusCode.NoContent,
            client.get("/api/annex-a/sessions/${s.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
            }.status
        )

        // Missing or wrong token returns 401
        assertEquals(HttpStatusCode.Unauthorized, client.get("/api/annex-a/sessions/${s.sessionId}/poll").status)
        assertEquals(
            HttpStatusCode.Unauthorized,
            client.get("/api/annex-a/sessions/${s.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer wrong-token")
            }.status
        )
        assertEquals(
            HttpStatusCode.Unauthorized,
            client.delete("/api/annex-a/sessions/${s.sessionId}") {
                header(HttpHeaders.Authorization, "Bearer wrong-token")
            }.status
        )

        // Unknown session returns 404
        assertEquals(
            HttpStatusCode.NotFound,
            client.post("/api/annex-a/s/nonexistent-session") {
                setBody(byteArrayOf(1, 2, 3))
            }.status
        )

        // Reply before wallet connects returns 409
        assertEquals(
            HttpStatusCode.Conflict,
            client.post("/api/annex-a/sessions/${s.sessionId}/reply") {
                contentTypeJson()
                header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                setBody(Json.encodeToString(AnnexAReplyRequest.serializer(), AnnexAReplyRequest(1, "AQID")))
            }.status
        )

        // Empty wallet body returns 400
        assertEquals(
            HttpStatusCode.BadRequest,
            client.post("/api/annex-a/s/${s.sessionId}") {
                setBody(ByteArray(0))
            }.status
        )

        // Oversized step 1 wallet body (> 256 KB) returns 413 with and without Content-Length
        val oversized = ByteArray(AnnexARelayService.MAX_STEP1_BYTES + 1024) { 0x55 }
        assertEquals(
            HttpStatusCode.PayloadTooLarge,
            client.post("/api/annex-a/s/${s.sessionId}") {
                setBody(oversized)
            }.status
        )
        assertEquals(
            HttpStatusCode.PayloadTooLarge,
            client.post("/api/annex-a/s/${s.sessionId}") {
                setBody(object : OutgoingContent.WriteChannelContent() {
                    override val contentType: ContentType = ContentType("application", "cbor")
                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeFully(oversized, 0, oversized.size)
                    }
                })
            }.status
        )

        // Advance to step 2 and verify browser DELETE unblocks waiting wallet with SESSION_TERMINATION CBOR
        coroutineScope {
            val step1WalletJob = async {
                client.post("/api/annex-a/s/${s.sessionId}") {
                    setBody(byteArrayOf(0x01, 0x02))
                }
            }
            val poll1 = client.get("/api/annex-a/sessions/${s.sessionId}/poll") {
                header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
            }
            assertEquals(HttpStatusCode.OK, poll1.status)
            assertEquals(
                HttpStatusCode.NoContent,
                client.post("/api/annex-a/sessions/${s.sessionId}/reply") {
                    contentTypeJson()
                    header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                    setBody(Json.encodeToString(AnnexAReplyRequest.serializer(), AnnexAReplyRequest(1, "AQID")))
                }.status
            )
            assertEquals(HttpStatusCode.OK, step1WalletJob.await().status)

            val step2WalletJob = async {
                client.post("/api/annex-a/s/${s.sessionId}") {
                    setBody(byteArrayOf(0x03, 0x04))
                }
            }
            delay(20.milliseconds)
            assertEquals(
                HttpStatusCode.NoContent,
                client.delete("/api/annex-a/sessions/${s.sessionId}") {
                    header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                }.status
            )
            val termResponse = step2WalletJob.await()
            assertEquals(HttpStatusCode.OK, termResponse.status)
            val termMap = Cbor.decode(ByteString(termResponse.bodyAsBytes()))
            assertEquals(Constants.SESSION_DATA_STATUS_SESSION_TERMINATION, termMap["status"].asNumber)
        }
    }

    @Test
    fun testStep2TimeoutReturnsTerminationAndRateLimitEnforced() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val relayService = AnnexARelayService(
            clock = clock,
            maxSessions = 5,
            pollTimeout = 50.milliseconds,
            walletWaitTimeout = 80.milliseconds,
        )
        application {
            configureAnnexARelayRouting(annexARelayService = relayService, trustedProxies = emptySet())
        }

        // Verify step 2 wallet timeout yields safe SESSION_TERMINATION CBOR
        val s = Json.decodeFromString(
            CreateAnnexASessionResponse.serializer(),
            client.post("/api/annex-a/sessions").bodyAsText()
        )
        coroutineScope {
            val step1Job = async {
                client.post("/api/annex-a/s/${s.sessionId}") { setBody(byteArrayOf(0x10)) }
            }
            assertEquals(
                HttpStatusCode.OK,
                client.get("/api/annex-a/sessions/${s.sessionId}/poll") {
                    header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                }.status
            )
            assertEquals(
                HttpStatusCode.NoContent,
                client.post("/api/annex-a/sessions/${s.sessionId}/reply") {
                    contentTypeJson()
                    header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                    setBody(Json.encodeToString(AnnexAReplyRequest.serializer(), AnnexAReplyRequest(1, "AQID")))
                }.status
            )
            assertEquals(HttpStatusCode.OK, step1Job.await().status)
        }

        val step2TimedOut = client.post("/api/annex-a/s/${s.sessionId}") {
            setBody(byteArrayOf(0x20))
        }
        assertEquals(HttpStatusCode.OK, step2TimedOut.status)
        assertEquals(
            Constants.SESSION_DATA_STATUS_SESSION_TERMINATION,
            Cbor.decode(ByteString(step2TimedOut.bodyAsBytes()))["status"].asNumber
        )

        // Fill maxSessions = 5 capacity and verify 429 even with spoofed X-Forwarded-For
        repeat(5) {
            assertEquals(HttpStatusCode.Created, client.post("/api/annex-a/sessions").status)
        }
        assertEquals(
            HttpStatusCode.TooManyRequests,
            client.post("/api/annex-a/sessions") {
                header("X-Forwarded-For", "203.0.113.55")
            }.status
        )

        // Advancing past TTL frees sessions
        clock.advanceBy(6.minutes)
        assertEquals(HttpStatusCode.Created, client.post("/api/annex-a/sessions").status)
    }

    @Test
    fun testAuthBeforeReplyBodyReadConcurrentWalletPostConflictAndSecurityHeaders() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val relayService = AnnexARelayService(
            clock = clock,
            pollTimeout = 200.milliseconds,
            walletWaitTimeout = 400.milliseconds,
        )
        application {
            configureAnnexARelayRouting(annexARelayService = relayService, trustedProxies = emptySet())
        }

        val createResp = client.post("/api/annex-a/sessions")
        assertEquals(HttpStatusCode.Created, createResp.status)
        assertEquals("nosniff", createResp.headers["X-Content-Type-Options"])
        assertEquals("DENY", createResp.headers["X-Frame-Options"])
        assertEquals("no-referrer", createResp.headers["Referrer-Policy"])
        assertTrue(createResp.headers["Content-Security-Policy"]?.contains("default-src 'self'") == true)
        assertEquals("no-store", createResp.headers[HttpHeaders.CacheControl])
        assertEquals("no-cache", createResp.headers[HttpHeaders.Pragma])

        val s = Json.decodeFromString(CreateAnnexASessionResponse.serializer(), createResp.bodyAsText())

        // Unauthenticated / bad-token oversized reply must fail 401 BEFORE reading body (not 413).
        val oversizedReply = """{"step":1,"payloadBase64Url":"${"A".repeat(MAX_ANNEX_A_REPLY_JSON_BYTES + 4096)}"}"""
        val unauthOversizedResp = client.post("/api/annex-a/sessions/${s.sessionId}/reply") {
            contentTypeJson()
            header(HttpHeaders.Authorization, "Bearer wrong-token")
            setBody(oversizedReply)
        }
        assertEquals(HttpStatusCode.Unauthorized, unauthOversizedResp.status)
        assertEquals("no-store", unauthOversizedResp.headers[HttpHeaders.CacheControl])
        assertEquals("nosniff", unauthOversizedResp.headers["X-Content-Type-Options"])

        // Concurrent wallet POSTs to the same session must reject the second POST with 409 Conflict.
        coroutineScope {
            val firstPost = async {
                client.post("/api/annex-a/s/${s.sessionId}") {
                    setBody(byteArrayOf(0x01, 0x02))
                }
            }
            delay(20.milliseconds)
            val secondPost = client.post("/api/annex-a/s/${s.sessionId}") {
                setBody(byteArrayOf(0x03, 0x04))
            }
            assertEquals(HttpStatusCode.Conflict, secondPost.status)
            assertEquals("no-store", secondPost.headers[HttpHeaders.CacheControl])

            assertEquals(
                HttpStatusCode.OK,
                client.get("/api/annex-a/sessions/${s.sessionId}/poll") {
                    header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                }.status,
            )
            assertEquals(
                HttpStatusCode.NoContent,
                client.post("/api/annex-a/sessions/${s.sessionId}/reply") {
                    contentTypeJson()
                    header(HttpHeaders.Authorization, "Bearer ${s.browserToken}")
                    setBody(Json.encodeToString(AnnexAReplyRequest.serializer(), AnnexAReplyRequest(1, "AQID")))
                }.status,
            )
            assertEquals(HttpStatusCode.OK, firstPost.await().status)
        }
    }

    @Test
    fun testGlobalBufferCapEnforcedAndReleasedAfterFailure() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        // Allow 2 step-1 reservations (2 * 256 KiB = 512 KiB), reject a 3rd.
        val relayService = AnnexARelayService(
            clock = clock,
            maxSessions = 10,
            maxTotalBufferedBytes = AnnexARelayService.MAX_STEP1_BYTES.toLong() * 2,
            pollTimeout = 50.milliseconds,
            walletWaitTimeout = 400.milliseconds,
        )
        application {
            configureAnnexARelayRouting(annexARelayService = relayService, trustedProxies = emptySet())
        }

        val s1 = Json.decodeFromString(CreateAnnexASessionResponse.serializer(), client.post("/api/annex-a/sessions").bodyAsText())
        val s2 = Json.decodeFromString(CreateAnnexASessionResponse.serializer(), client.post("/api/annex-a/sessions").bodyAsText())
        val s3 = Json.decodeFromString(CreateAnnexASessionResponse.serializer(), client.post("/api/annex-a/sessions").bodyAsText())

        val r1 = relayService.reserveWalletPost(s1.sessionId)
        val r2 = relayService.reserveWalletPost(s2.sessionId)
        try {
            val cappedResp = client.post("/api/annex-a/s/${s3.sessionId}") {
                setBody(byteArrayOf(0x05))
            }
            assertEquals(HttpStatusCode.TooManyRequests, cappedResp.status)
        } finally {
            relayService.releaseWalletPostReservation(r1)
            relayService.releaseWalletPostReservation(r2)
        }

        // After releasing reservations, step-1 POST succeeds again.
        coroutineScope {
            val s3Post = async {
                client.post("/api/annex-a/s/${s3.sessionId}") { setBody(byteArrayOf(0x06)) }
            }
            delay(20.milliseconds)
            assertEquals(
                HttpStatusCode.OK,
                client.get("/api/annex-a/sessions/${s3.sessionId}/poll") {
                    header(HttpHeaders.Authorization, "Bearer ${s3.browserToken}")
                }.status,
            )
            assertEquals(
                HttpStatusCode.NoContent,
                client.post("/api/annex-a/sessions/${s3.sessionId}/reply") {
                    contentTypeJson()
                    header(HttpHeaders.Authorization, "Bearer ${s3.browserToken}")
                    setBody(Json.encodeToString(AnnexAReplyRequest.serializer(), AnnexAReplyRequest(1, "AQID")))
                }.status,
            )
            assertEquals(HttpStatusCode.OK, s3Post.await().status)
        }
    }

    @Test
    fun testPollCancellationRequeuesMessageAndStep1CancellationClosesSession() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val relayService = AnnexARelayService(
            clock = clock,
            pollTimeout = 500.milliseconds,
            walletWaitTimeout = 500.milliseconds,
        )

        // 1. Cancelled poller race: poll completes just as poller is cancelled before consuming msg.
        val s1 = relayService.createSession("127.0.0.1")
        val pollJob = launch {
            relayService.pollForWalletMessage(s1.sessionId, s1.browserToken)
        }
        // Let pollJob suspend on pendingPoll.
        testScheduler.runCurrent()

        val walletJob = async {
            relayService.handleWalletPost(s1.sessionId, byteArrayOf(0x11, 0x22))
        }
        // handleWalletPost synchronously completes pendingPoll before suspending; cancel pollJob
        // before pollJob runs its continuation past withTimeoutOrNull.
        pollJob.cancel()
        pollJob.join()

        val recovered = relayService.pollForWalletMessage(s1.sessionId, s1.browserToken)
        assertNotNull(recovered)
        assertEquals(1, recovered.step)
        assertEquals(ByteString(0x11, 0x22).toBase64Url(), recovered.payloadBase64Url)

        relayService.submitBrowserReply(s1.sessionId, s1.browserToken, 1, byteArrayOf(0x33))
        assertEquals(byteArrayOf(0x33).toList(), walletJob.await().toList())

        // 2. Step-1 wallet cancellation removes and closes the session cleanly.
        val s2 = relayService.createSession("127.0.0.1")
        val canceledWalletJob = async {
            relayService.handleWalletPost(s2.sessionId, byteArrayOf(0x44))
        }
        delay(10.milliseconds)
        canceledWalletJob.cancel()
        runCatching { canceledWalletJob.await() }

        val err = kotlin.test.assertFailsWith<AnnexARelayException> {
            relayService.pollForWalletMessage(s2.sessionId, s2.browserToken)
        }
        assertEquals(HttpStatusCode.NotFound, err.status)
    }

    private fun io.ktor.client.request.HttpRequestBuilder.contentTypeJson() {
        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
    }
}
