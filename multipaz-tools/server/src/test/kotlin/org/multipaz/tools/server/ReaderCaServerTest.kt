@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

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
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.OID
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class ReaderCaServerTest {

    private class MutableClock(var current: Instant) : Clock {
        override fun now(): Instant = current
        fun advanceBy(duration: Duration) {
            current += duration
        }
    }

    @Test
    fun testAllThreeProfilesRootCertsDownloadAndSummary() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val service = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.example.org",
            clock = clock,
            envProvider = { null },
        )
        application {
            configureReaderCaRouting(readerCaService = service, trustedProxies = emptySet())
        }

        val summaryResp = client.get("/api/verifier/reader-roots")
        assertEquals(HttpStatusCode.OK, summaryResp.status)
        assertEquals("no-cache", summaryResp.headers[HttpHeaders.CacheControl])
        val summaries = Json.decodeFromString(
            ListSerializer(ReaderRootSummary.serializer()),
            summaryResp.bodyAsText()
        )
        assertEquals(listOf("p384", "mldsa65", "pqt"), summaries.map { it.id })
        assertEquals(
            listOf(
                Algorithm.ESP384.name,
                Algorithm.ML_DSA_65.name,
                Algorithm.ML_DSA_65_ES384.name,
            ),
            summaries.map { it.algorithm }
        )

        for (profile in ReaderRootProfile.entries) {
            val pemResp = client.get("/verifier/reader-root/${profile.id}.pem")
            assertEquals(HttpStatusCode.OK, pemResp.status)
            assertEquals("no-cache", pemResp.headers[HttpHeaders.CacheControl])
            assertTrue(
                pemResp.headers[HttpHeaders.ContentDisposition]?.contains("multipaz-tools-reader-root-${profile.id}.pem") == true
            )
            val pemCert = X509Cert.fromPem(pemResp.bodyAsText())

            val derResp = client.get("/verifier/reader-root/${profile.id}.der")
            assertEquals(HttpStatusCode.OK, derResp.status)
            assertEquals("no-cache", derResp.headers[HttpHeaders.CacheControl])
            val derCert = X509Cert(ByteString(derResp.bodyAsBytes()))
            assertEquals(pemCert.encoded, derCert.encoded)

            X509CertChain(listOf(derCert)).validate(validateAt = clock.now())
            assertTrue(X509KeyUsage.KEY_CERT_SIGN in derCert.keyUsage)
            assertTrue(X509KeyUsage.CRL_SIGN in derCert.keyUsage)

            when (profile) {
                ReaderRootProfile.P384 -> {
                    val pub = derCert.publicKey as EcPublicKey
                    assertEquals(EcCurve.P384, pub.curve)
                }
                ReaderRootProfile.ML_DSA_65 -> {
                    val pub = derCert.publicKey as MlDsaPublicKey
                    assertEquals(Algorithm.ML_DSA_65, pub.algorithm)
                }
                ReaderRootProfile.PQT -> {
                    val pub = derCert.publicKey as HybridPublicKey
                    assertEquals(Algorithm.ML_DSA_65_ES384, pub.algorithm)
                }
            }
        }

        assertEquals(HttpStatusCode.NotFound, client.get("/verifier/reader-root/unknown.pem").status)
        assertEquals(HttpStatusCode.NotFound, client.get("/verifier/reader-root/p384.txt").status)
    }

    @Test
    fun testRootCaKeysPersistAcrossRestart() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val storage = EphemeralStorage(clock = clock)

        val firstService = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.multipaz.org",
            clock = clock,
            envProvider = { null },
        )
        val firstCerts = ReaderRootProfile.entries.associateWith { firstService.getRootCert(it) }

        val secondService = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.multipaz.org",
            clock = clock,
            envProvider = { null },
        )
        for (profile in ReaderRootProfile.entries) {
            assertEquals(firstCerts.getValue(profile).encoded, secondService.getRootCert(profile).encoded)
        }
    }

    @Test
    fun testCertifyKeysAndVerifyDeviceRequestAllProfiles() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val service = ReaderCaService.create(
            storage = EphemeralStorage(clock = clock),
            dnsName = "verifier.example.org",
            clock = clock,
            envProvider = { null },
        )
        application {
            configureReaderCaRouting(readerCaService = service, trustedProxies = emptySet())
        }

        val testKeys: Map<ReaderRootProfile, PrivateKey> = mapOf(
            ReaderRootProfile.P384 to Crypto.createEcPrivateKey(EcCurve.P384),
            ReaderRootProfile.ML_DSA_65 to Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65),
            ReaderRootProfile.PQT to Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384),
        )

        val sessionTranscript = buildCborArray {
            add("TestSessionTranscript")
        }

        for ((profile, privateKey) in testKeys) {
            val encodedPub = Cbor.encode(privateKey.publicKey.toCoseKey().toDataItem()).toByteArray().toBase64Url()
            val reqBody = Json.encodeToString(
                CertifyKeysRequest.serializer(),
                CertifyKeysRequest(profile = profile.id, publicKeys = listOf(encodedPub))
            )
            val resp = client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(reqBody)
            }
            assertEquals(HttpStatusCode.OK, resp.status, "Failed certifying ${profile.id}: ${resp.bodyAsText()}")
            val parsed = Json.decodeFromString(CertifyKeysResponse.serializer(), resp.bodyAsText())
            assertEquals(profile.id, parsed.profile)
            assertEquals(1, parsed.certChains.size)

            val certs = parsed.certChains.single().map { X509Cert(ByteString(it.fromBase64Url())) }
            assertEquals(2, certs.size)
            assertEquals(privateKey.publicKey, certs[0].publicKey)
            assertEquals(service.getRootCert(profile).encoded, certs[1].encoded)
            assertTrue(OID.ISO_18013_5_MDL_READER_AUTH.oid in certs[0].extendedKeyUsage)
            assertEquals(listOf("verifier.example.org"), certs[0].subjectAlternativeNameDnsNames)

            val chain = X509CertChain(certs)
            chain.validate(validateAt = clock.now())

            val certifiedKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = chain,
                privateKey = privateKey,
                algorithm = profile.algorithm,
            )

            // Test both readerAuthAll and per-doc readerAuth against DeviceRequest.verifyReaderAuthentication()
            val devReqInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0))),
                        purposeHints = emptyMap(),
                    )
                )
            )
            val devReqAll = buildDeviceRequest(
                sessionTranscript = sessionTranscript,
                deviceRequestInfo = devReqInfo,
            ) {
                addDocRequest(
                    docType = "org.iso.18013.5.1.mDL",
                    nameSpaces = mapOf("org.iso.18013.5.1" to mapOf("given_name" to false)),
                )
                addReaderAuthAll(certifiedKey)
            }
            val parsedAll = DeviceRequest.fromDataItem(Cbor.decode(Cbor.encode(devReqAll.toDataItem())))
            parsedAll.verifyReaderAuthentication(sessionTranscript = sessionTranscript, atTime = clock.now())
            assertEquals(1, parsedAll.readerAuthAll.size)

            val devReqPerDoc = buildDeviceRequest(sessionTranscript = sessionTranscript) {
                addDocRequest(
                    docType = "org.iso.18013.5.1.mDL",
                    nameSpaces = mapOf("org.iso.18013.5.1" to mapOf("family_name" to false)),
                    readerKey = certifiedKey,
                )
            }
            val parsedPerDoc = DeviceRequest.fromDataItem(Cbor.decode(Cbor.encode(devReqPerDoc.toDataItem())))
            parsedPerDoc.verifyReaderAuthentication(sessionTranscript = sessionTranscript, atTime = clock.now())
            assertTrue(parsedPerDoc.docRequests.single().readerAuth != null)
        }
    }

    @Test
    fun testRejectsCrossAlgorithmMismatchAndBadInputs() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val service = ReaderCaService.create(
            storage = EphemeralStorage(clock = clock),
            clock = clock,
            envProvider = { null },
        )
        application {
            configureReaderCaRouting(readerCaService = service, trustedProxies = emptySet())
        }

        val p256Pub = Cbor.encode(Crypto.createEcPrivateKey(EcCurve.P256).publicKey.toCoseKey().toDataItem()).toByteArray().toBase64Url()
        val p384Pub = Cbor.encode(Crypto.createEcPrivateKey(EcCurve.P384).publicKey.toCoseKey().toDataItem()).toByteArray().toBase64Url()
        val mlDsa65Pub = Cbor.encode(
            Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65).publicKey.toCoseKey().toDataItem()
        ).toByteArray().toBase64Url()
        val pqtPub = Cbor.encode(
            Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384).publicKey.toCoseKey().toDataItem()
        ).toByteArray().toBase64Url()

        val mismatches = listOf(
            "p384" to p256Pub,
            "p384" to mlDsa65Pub,
            "p384" to pqtPub,
            "mldsa65" to p384Pub,
            "mldsa65" to pqtPub,
            "pqt" to p384Pub,
            "pqt" to mlDsa65Pub,
        )
        for ((profileId, keyStr) in mismatches) {
            val resp = client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(Json.encodeToString(CertifyKeysRequest.serializer(), CertifyKeysRequest(profileId, listOf(keyStr))))
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status, "Expected 400 for profile=$profileId")
        }

        // Empty batch
        assertEquals(
            HttpStatusCode.BadRequest,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody("""{"profile":"p384","publicKeys":[]}""")
            }.status
        )

        // Over batch limit (> 10)
        val tooMany = List(11) { p384Pub }
        assertEquals(
            HttpStatusCode.BadRequest,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(Json.encodeToString(CertifyKeysRequest.serializer(), CertifyKeysRequest("p384", tooMany)))
            }.status
        )

        // Unknown profile (including P-256 explicitly)
        assertEquals(
            HttpStatusCode.BadRequest,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(Json.encodeToString(CertifyKeysRequest.serializer(), CertifyKeysRequest("p256", listOf(p256Pub))))
            }.status
        )

        // Malformed COSE payload
        assertEquals(
            HttpStatusCode.BadRequest,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody("""{"profile":"p384","publicKeys":["not-valid-cbor"]}""")
            }.status
        )

        // Oversized body with and without Content-Length
        val hugeJson = """{"profile":"p384","publicKeys":["${"A".repeat(ReaderCaService.MAX_CERTIFY_BODY_BYTES + 1024)}"]}"""
        assertEquals(
            HttpStatusCode.PayloadTooLarge,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(hugeJson)
            }.status
        )
        val hugeBytes = hugeJson.toByteArray()
        assertEquals(
            HttpStatusCode.PayloadTooLarge,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(object : OutgoingContent.WriteChannelContent() {
                    override val contentType: ContentType = ContentType.Application.Json
                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeFully(hugeBytes, 0, hugeBytes.size)
                    }
                })
            }.status
        )
    }

    @Test
    fun testCertifyKeysRateLimitAndTrustedProxyGating() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val service = ReaderCaService.create(
            storage = EphemeralStorage(clock = clock),
            clock = clock,
            envProvider = { null },
        )
        application {
            configureReaderCaRouting(readerCaService = service, trustedProxies = emptySet())
        }

        val p384Pub = Cbor.encode(Crypto.createEcPrivateKey(EcCurve.P384).publicKey.toCoseKey().toDataItem()).toByteArray().toBase64Url()
        val batchOf10 = Json.encodeToString(
            CertifyKeysRequest.serializer(),
            CertifyKeysRequest("p384", List(10) { p384Pub })
        )

        // Consume all 60 allowed keys in the 10-minute window
        repeat(6) {
            val resp = client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(batchOf10)
            }
            assertEquals(HttpStatusCode.OK, resp.status)
        }

        // Spoofing X-Forwarded-For must not bypass rate limit when trustedProxies is empty
        val limitedResp = client.post("/api/verifier/certify-keys") {
            contentTypeJson()
            header("X-Forwarded-For", "198.51.100.77")
            setBody(Json.encodeToString(CertifyKeysRequest.serializer(), CertifyKeysRequest("p384", listOf(p384Pub))))
        }
        assertEquals(HttpStatusCode.TooManyRequests, limitedResp.status)

        // Advance clock past window; certification succeeds again
        clock.advanceBy(10.minutes)
        assertEquals(
            HttpStatusCode.OK,
            client.post("/api/verifier/certify-keys") {
                contentTypeJson()
                setBody(Json.encodeToString(CertifyKeysRequest.serializer(), CertifyKeysRequest("p384", listOf(p384Pub))))
            }.status
        )
    }

    @Test
    fun testBatchSizeValidatedBeforeDecodingAndSecurityHeadersPresent() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_750_000_000L))
        val service = ReaderCaService.create(
            storage = EphemeralStorage(clock = clock),
            clock = clock,
            envProvider = { null },
        )
        application {
            configureReaderCaRouting(readerCaService = service, trustedProxies = emptySet())
        }

        // Batch exceeding MAX_BATCH_SIZE with malformed entries must fail on batch limit BEFORE COSE decoding.
        val oversizedMalformed = List(ReaderCaService.MAX_BATCH_SIZE + 1) { "not!valid!cose!or!base64url" }
        val overLimitResp = client.post("/api/verifier/certify-keys") {
            contentTypeJson()
            setBody(
                Json.encodeToString(
                    CertifyKeysRequest.serializer(),
                    CertifyKeysRequest("p384", oversizedMalformed),
                )
            )
        }
        assertEquals(HttpStatusCode.BadRequest, overLimitResp.status)
        assertTrue("Too many public keys" in overLimitResp.bodyAsText())
        assertEquals("nosniff", overLimitResp.headers["X-Content-Type-Options"])
        assertEquals("DENY", overLimitResp.headers["X-Frame-Options"])
        assertEquals("no-referrer", overLimitResp.headers["Referrer-Policy"])
        assertTrue(overLimitResp.headers["Content-Security-Policy"]?.contains("default-src 'self'") == true)
        assertEquals("no-store", overLimitResp.headers[HttpHeaders.CacheControl])
        assertEquals("no-cache", overLimitResp.headers[HttpHeaders.Pragma])

        // Auto-generated certs must be clearly labeled as TEST certs.
        val p384Pub = Cbor.encode(Crypto.createEcPrivateKey(EcCurve.P384).publicKey.toCoseKey().toDataItem()).toByteArray().toBase64Url()
        val okResp = client.post("/api/verifier/certify-keys") {
            contentTypeJson()
            setBody(Json.encodeToString(CertifyKeysRequest.serializer(), CertifyKeysRequest("p384", listOf(p384Pub))))
        }
        assertEquals(HttpStatusCode.OK, okResp.status)
        assertEquals("no-store", okResp.headers[HttpHeaders.CacheControl])
        val parsed = Json.decodeFromString(CertifyKeysResponse.serializer(), okResp.bodyAsText())
        val certs = parsed.certChains.single().map { X509Cert(ByteString(it.fromBase64Url())) }
        assertTrue("TEST Reader" in certs[0].subject.name)
        assertTrue("TEST Reader Root" in certs[1].subject.name)
    }

    @Test
    fun testRejectsNonCaOrExpiredEnvRootAndSetsSqlitePermissions() = runTest {
        val now = Instant.fromEpochSeconds(1_750_000_000L)
        val clock = MutableClock(now)
        val key = Crypto.createEcPrivateKey(EcCurve.P384)

        // 1. Non-CA end-entity cert must be rejected even if algorithm matches profile.
        val nonCaCert = X509Cert.Builder(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, Algorithm.ESP384),
            serialNumber = ASN1Integer(10L),
            subject = X500Name.fromName("CN=Non-CA Leaf,O=Multipaz,C=US"),
            issuer = X500Name.fromName("CN=Non-CA Leaf,O=Multipaz,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 1.days,
        ).apply {
            setBasicConstraints(ca = false, pathLenConstraint = null)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }.build()
        val nonCaP12B64 = Pkcs12(key, X509CertChain(listOf(nonCaCert))).toDer(null).toByteArray().toBase64()
        assertFailsWith<IllegalArgumentException> {
            ReaderCaService.create(
                storage = EphemeralStorage(clock = clock),
                clock = clock,
                envProvider = { env -> if (env == "READER_ROOT_P384_PKCS12_B64") nonCaP12B64 else null },
            )
        }

        // 2. Expired CA cert must be rejected.
        val expiredCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.anonymous(key, Algorithm.ESP384),
            subject = X500Name.fromName("CN=Expired Reader Root,O=Multipaz,C=US"),
            serial = ASN1Integer(11L),
            validFrom = now - 10.days,
            validUntil = now - 1.days,
        )
        val expiredP12B64 = Pkcs12(key, X509CertChain(listOf(expiredCert))).toDer(null).toByteArray().toBase64()
        assertFailsWith<IllegalArgumentException> {
            ReaderCaService.create(
                storage = EphemeralStorage(clock = clock),
                clock = clock,
                envProvider = { env -> if (env == "READER_ROOT_P384_PKCS12_B64") expiredP12B64 else null },
            )
        }

        // 3. Newly created SQLite DB file receives 0600 permissions on POSIX filesystems.
        val tempDir = Files.createTempDirectory("reader-ca-perm-test")
        try {
            val dbFile = tempDir.resolve("nested/verifier.db")
            ReaderCaService.createDefault(
                dbPath = dbFile.toString(),
                clock = clock,
                envProvider = { null },
            )
            assertTrue(Files.exists(dbFile))
            try {
                val perms = Files.getPosixFilePermissions(dbFile)
                assertEquals(PosixFilePermissions.fromString("rw-------"), perms)
            } catch (_: UnsupportedOperationException) {
                // Skip permission check on non-POSIX filesystems.
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    private fun io.ktor.client.request.HttpRequestBuilder.contentTypeJson() {
        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
    }
}
