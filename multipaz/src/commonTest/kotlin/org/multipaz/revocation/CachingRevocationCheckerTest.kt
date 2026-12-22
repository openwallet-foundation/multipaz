package org.multipaz.revocation

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1String
import org.multipaz.asn1.ASN1StringTag
import org.multipaz.asn1.OID
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.document.DocumentStore
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.buildJwt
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
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class CachingRevocationCheckerTest {
    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    @Test
    fun statusListOutOfBoundsJwt() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val builder = StatusList.Builder(1)
        builder.addStatus(3, 1)
        val uri = "https://issuer.example/statuslists/1"
        val jwt = builder.build().compress().serializeAsJwt(dsKey, uri)
        val engine = MockEngine {
            respond(
                content = jwt,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt")
            )
        }
        val checker = CachingRevocationChecker(EphemeralStorage(), HttpClient(engine))

        val validResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = true
        )
        assertEquals(RevocationCheckState.VALID, validResult.state)
        assertTrue(validResult.isTrusted)
        assertNull(validResult.error)

        val revokedResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 3, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = true
        )
        assertEquals(RevocationCheckState.INVALID, revokedResult.state)
        assertTrue(revokedResult.isTrusted)
        assertNull(revokedResult.error)

        val outOfBoundsResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 100000, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = true
        )
        assertEquals(RevocationCheckState.UNKNOWN, outOfBoundsResult.state)
        assertFalse(outOfBoundsResult.isTrusted)
        assertTrue(outOfBoundsResult.error is IndexOutOfBoundsException)

        val negativeIndexResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = -1, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = true
        )
        assertEquals(RevocationCheckState.UNKNOWN, negativeIndexResult.state)
        assertFalse(negativeIndexResult.isTrusted)
        assertTrue(negativeIndexResult.error is IndexOutOfBoundsException)
    }

    @Test
    fun statusListOutOfBoundsCwt() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val builder = StatusList.Builder(2)
        builder.addStatus(1, 2)
        val uri = "https://issuer.example/statuslists/1"
        val cwt = builder.build().compress().serializeAsCwt(dsKey, uri)
        val engine = MockEngine {
            respond(
                content = cwt.toByteArray(),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+cwt")
            )
        }
        val checker = CachingRevocationChecker(EphemeralStorage(), HttpClient(engine))

        val suspendedResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 1, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = false
        )
        assertEquals(RevocationCheckState.SUSPENDED, suspendedResult.state)
        assertTrue(suspendedResult.isTrusted)
        assertNull(suspendedResult.error)

        val outOfBoundsResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 4, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = false
        )
        assertEquals(RevocationCheckState.UNKNOWN, outOfBoundsResult.state)
        assertFalse(outOfBoundsResult.isTrusted)
        assertTrue(outOfBoundsResult.error is IndexOutOfBoundsException)
    }

    @Test
    fun statusListSubjectMismatch() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val builder = StatusList.Builder(1)
        builder.addStatus(3, 1)
        val compressed = builder.build().compress()
        val wrongSub = "https://issuer.example/statuslists/other"
        val jwt = compressed.serializeAsJwt(dsKey, wrongSub)
        val cwt = compressed.serializeAsCwt(dsKey, wrongSub)

        val jwtEngine = MockEngine {
            respond(
                content = jwt,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt")
            )
        }
        val jwtChecker = CachingRevocationChecker(EphemeralStorage(), HttpClient(jwtEngine))
        val jwtResult = jwtChecker.check(
            revocationStatus = RevocationStatus.StatusList(
                idx = 0,
                uri = "https://issuer.example/statuslists/1",
                certificate = null
            ),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = true
        )
        assertEquals(RevocationCheckState.UNKNOWN, jwtResult.state)
        assertFalse(jwtResult.isTrusted)
        assertNotNull(jwtResult.error)

        val cwtEngine = MockEngine {
            respond(
                content = cwt.toByteArray(),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+cwt")
            )
        }
        val cwtChecker = CachingRevocationChecker(EphemeralStorage(), HttpClient(cwtEngine))
        val cwtResult = cwtChecker.check(
            revocationStatus = RevocationStatus.StatusList(
                idx = 0,
                uri = "https://issuer.example/statuslists/1",
                certificate = null
            ),
            issuerCert = iacaCert,
            onlyTrusted = true,
            preferJwt = false
        )
        assertEquals(RevocationCheckState.UNKNOWN, cwtResult.state)
        assertFalse(cwtResult.isTrusted)
        assertNotNull(cwtResult.error)
    }

    @Test
    fun identifierListSubjectMismatch() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val revokedId = "11223344".fromHex()
        val validId = "55667788".fromHex()
        val identifierList = IdentifierList(setOf(revokedId))
        val uri = "https://issuer.example/identifierlists/1"
        val validCwt = identifierList.serializeAsCwt(dsKey, uri)
        val wrongSubCwt = identifierList.serializeAsCwt(dsKey, "https://issuer.example/identifierlists/other")

        val validEngine = MockEngine {
            respond(
                content = validCwt.toByteArray(),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt")
            )
        }
        val validChecker = CachingRevocationChecker(EphemeralStorage(), HttpClient(validEngine))
        val revokedCheck = validChecker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = revokedId, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true
        )
        assertEquals(RevocationCheckState.INVALID, revokedCheck.state)
        assertTrue(revokedCheck.isTrusted)

        val validCheck = validChecker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = validId, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true
        )
        assertEquals(RevocationCheckState.VALID, validCheck.state)
        assertTrue(validCheck.isTrusted)

        val wrongSubEngine = MockEngine {
            respond(
                content = wrongSubCwt.toByteArray(),
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt")
            )
        }
        val wrongSubChecker = CachingRevocationChecker(EphemeralStorage(), HttpClient(wrongSubEngine))
        val wrongSubCheck = wrongSubChecker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = validId, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true
        )
        assertEquals(RevocationCheckState.UNKNOWN, wrongSubCheck.state)
        assertFalse(wrongSubCheck.isTrusted)
        assertNotNull(wrongSubCheck.error)
    }

    @Test
    fun identifierListCwtExpirationRoundtrip() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val exp = now + 90.minutes
        val revokedId = "deadbeef".fromHex()
        val list = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = now,
            expirationTime = exp
        )
        val uri = "https://issuer.example/identifierlists/exp-test"
        val cwt = list.serializeAsCwt(dsKey, uri)

        val parsedTrusted = IdentifierList.fromCwt(cwt, iacaCert, atTime = now)
        assertEquals(now, parsedTrusted.creationTime)
        assertEquals(exp, parsedTrusted.expirationTime)
        assertTrue(parsedTrusted.contains(revokedId))

        val parsedNoTrust = IdentifierList.fromCwtNoTrust(cwt)
        assertEquals(now, parsedNoTrust.creationTime)
        assertEquals(exp, parsedNoTrust.expirationTime)
        assertTrue(parsedNoTrust.contains(revokedId))
    }

    @Test
    fun rejectsSpoofedEmbeddedCertificateWithoutAndWithIssuerCert() = runTest {
        val legitimateKey = createTestDsKey()
        val legitimateRoot = legitimateKey.certChain.certificates.last()
        val attackerKey = createTestDsKey()
        val attackerRoot = attackerKey.certChain.certificates.last()

        val builder = StatusList.Builder(1).apply { addStatus(0, 0) }
        val uri = "https://issuer.example/statuslists/spoofed-cert"
        val attackerSignedJwt = builder.build().compress().serializeAsJwt(attackerKey, uri)

        val engine = MockEngine {
            respond(
                content = attackerSignedJwt,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt")
            )
        }
        val checker = CachingRevocationChecker(EphemeralStorage(), HttpClient(engine))

        // Embedded certificate with null caller issuerCert must fail closed in trusted mode
        val nullIssuerResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = attackerRoot),
            issuerCert = null,
            onlyTrusted = true,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.UNKNOWN, nullIssuerResult.state)
        assertFalse(nullIssuerResult.isTrusted)
        assertIs<InvalidRequestException>(nullIssuerResult.error)

        // Embedded certificate from an unrelated CA must fail even when valid caller issuerCert is given
        val spoofedEmbeddedResult = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = attackerRoot),
            issuerCert = legitimateRoot,
            onlyTrusted = true,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.UNKNOWN, spoofedEmbeddedResult.state)
        assertFalse(spoofedEmbeddedResult.isTrusted)
        assertIs<InvalidRequestException>(spoofedEmbeddedResult.error)

        // Positive control: embedded certificate chaining under caller issuerCert is accepted
        val now = Clock.System.now()
        val delegatedKeyPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCaCert = buildX509Cert(
            publicKey = rootCaPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(rootCaPriv, Algorithm.ES256),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Legitimate Root"),
            issuer = X500Name.fromName("CN=Legitimate Root"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(true, 0)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
        }
        val delegatedCert = buildX509Cert(
            publicKey = delegatedKeyPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(rootCaPriv, Algorithm.ES256),
            serialNumber = ASN1Integer(2),
            subject = X500Name.fromName("CN=Delegated Status List Signer"),
            issuer = rootCaCert.subject,
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCaCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
        val delegatedSigner = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(delegatedCert)),
            privateKey = delegatedKeyPriv,
        )
        val delegatedJwt = builder.build().compress().serializeAsJwt(delegatedSigner, uri)
        val delegatedEngine = MockEngine {
            respond(
                content = delegatedJwt,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt")
            )
        }
        val delegatedChecker = CachingRevocationChecker(EphemeralStorage(), HttpClient(delegatedEngine))
        val validDelegated = delegatedChecker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = delegatedCert),
            issuerCert = rootCaCert,
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.VALID, validDelegated.state)
        assertTrue(validDelegated.isTrusted)
        assertNull(validDelegated.error)
    }

    @Test
    fun isolatesCacheKeysByIssuerCertAndRejectsExpiredCacheOnErrorOr304() = runTest {
        val dsKeyA = createTestDsKey()
        val rootA = dsKeyA.certChain.certificates.last()
        val dsKeyB = createTestDsKey()
        val rootB = dsKeyB.certChain.certificates.last()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val uri = "https://issuer.example/statuslists/shared-uri"

        val listA = StatusList.Builder(1).build().compress(timeToLive = 10.minutes)
        val jwtA = listA.serializeAsJwt(dsKeyA, uri)
        var returnError = false
        var returnNotModified = false
        var httpCalls = 0
        val engine = MockEngine {
            httpCalls++
            when {
                returnNotModified -> respond(
                    content = "",
                    status = HttpStatusCode.NotModified,
                    headers = headersOf(HttpHeaders.ETag, "\"v1\"")
                )
                returnError -> respond(
                    content = "server error",
                    status = HttpStatusCode.InternalServerError,
                )
                else -> respond(
                    content = jwtA,
                    status = HttpStatusCode.OK,
                    headers = headersOf(
                        HttpHeaders.ContentType to listOf("application/statuslist+jwt"),
                        HttpHeaders.ETag to listOf("\"v1\""),
                    )
                )
            }
        }
        val checker = CachingRevocationChecker(EphemeralStorage(), HttpClient(engine))

        // 1. Prime cache under rootA
        val resA = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = rootA,
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.VALID, resA.state)
        assertTrue(resA.isTrusted)

        // 2. Querying the same URI with a different rootB must NOT reuse rootA's cached entry
        val resB = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = rootB,
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.UNKNOWN, resB.state)
        assertFalse(resB.isTrusted)
        assertEquals(2, httpCalls)

        // 3. After status list expiration, both HTTP 500 and HTTP 304 Not Modified must reject stale cache
        returnError = true
        val expiredOnError = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = rootA,
            onlyTrusted = true,
            atTime = now + 20.minutes,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.UNKNOWN, expiredOnError.state)
        assertFalse(expiredOnError.isTrusted)

        returnError = false
        returnNotModified = true
        val expiredOn304 = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = rootA,
            onlyTrusted = true,
            atTime = now + 20.minutes,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.UNKNOWN, expiredOn304.state)
        assertFalse(expiredOn304.isTrusted)

        // 4. Positive: HTTP 304 while still fresh at atTime succeeds
        val freshOn304 = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = rootA,
            onlyTrusted = true,
            atTime = now + 2.minutes,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.VALID, freshOn304.state)
        assertTrue(freshOn304.isTrusted)
    }

    @Test
    fun statusListRespectsMinimumOfExpAndFetchedAtPlusTtlAndUntrustedRevocationInfo() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val uri = "https://issuer.example/statuslists/short-ttl"
        val encodedList = StatusList.Builder(1).build().compress().compressedStatusList.toBase64Url()

        // exp is +2 hours, but ttl is 30 seconds -> expires at fetchedAt + 30s
        val jwt = buildJwt(
            type = "statuslist+jwt",
            key = dsKey,
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put("sub", uri)
            putJsonObject("status_list") {
                put("bits", 1)
                put("lst", encodedList)
            }
            put("ttl", 30)
        }
        val parsed = CompressedStatusList.fromJwt(
            jwt = jwt,
            trustedRootCert = iacaCert,
            atTime = now,
            fetchedAt = now,
        )
        assertEquals(now + 30.seconds, parsed.expirationTime)

        // Untrusted credential must yield null issuerCert in RevocationInfo
        val untrustedSdJwt = buildJwt(
            type = "dc+sd-jwt",
            key = dsKey,
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "https://example.com/pid")
            putJsonObject("status") {
                putJsonObject("status_list") {
                    put("idx", 0)
                    put("uri", uri)
                }
            }
        } + "~"
        val store = DocumentStore.Builder(
            storage = EphemeralStorage(),
            secureAreaRepository = SecureAreaRepository.Builder().build(),
        ).build()
        val doc = store.createDocument()
        val cred = KeylessSdJwtVcCredential.create(
            document = doc,
            asReplacementForIdentifier = null,
            domain = "sdjwt",
            vct = "https://example.com/pid",
        )
        cred.certify(untrustedSdJwt.encodeToByteString())
        val emptyTrustManager = TrustManager(EphemeralStorage())
        val info = cred.getRevocationInfo(emptyTrustManager)
        assertNotNull(info)
        assertNull(info.certificate)
    }

    @Test
    fun prefetchFromAggregationUriPopulatesCacheForStatusAndIdentifierLists() = runTest {
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val aggUri = "https://issuer.example/aggregation"
        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(iacaPriv, Algorithm.ESP256),
            subject = X500Name.fromName("CN=Agg IACA,C=US"),
            serial = ASN1Integer(100L),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
            revocationAggregationUri = aggUri,
        )
        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv),
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("CN=Agg DS,C=US"),
            serial = ASN1Integer(101L),
            validFrom = now - 1.days,
            validUntil = now + 10.days,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(dsCert, iacaCert)),
            privateKey = dsPriv,
            algorithm = Algorithm.ESP256,
        )

        val jwtUri = "https://issuer.example/status/list1.jwt"
        val cwtUri = "https://issuer.example/status/list2.cwt"
        val idUri = "https://issuer.example/idlist/list3.cwt"

        val jwtBytes = StatusList.Builder(1).apply { addStatus(0, 1) }.build()
            .compress(aggregationUri = aggUri)
            .serializeAsJwt(dsKey, jwtUri)
            .encodeToByteArray()
        val cwtBytes = StatusList.Builder(2).apply { addStatus(1, 2) }.build()
            .compress(aggregationUri = aggUri)
            .serializeAsCwt(dsKey, cwtUri)
        val revokedId = "11223344".fromHex()
        val idListBytes = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = now,
            expirationTime = now + 2.hours,
            aggregationUri = aggUri,
        ).serializeAsCwt(dsKey, idUri)

        val manifestJson = buildJsonObject {
            putJsonArray("status_lists") {
                add(jwtUri)
                add(cwtUri)
                add(idUri)
            }
        }.toString()

        val requestCounts = mutableMapOf<String, Int>()
        val engine = MockEngine { request ->
            val url = request.url.toString()
            requestCounts[url] = (requestCounts[url] ?: 0) + 1
            when (url) {
                aggUri -> respond(
                    content = manifestJson,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                jwtUri -> respond(
                    content = jwtBytes,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt"),
                )
                cwtUri -> respond(
                    content = cwtBytes.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+cwt"),
                )
                idUri -> respond(
                    content = idListBytes.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt"),
                )
                else -> respond(content = "not found", status = HttpStatusCode.NotFound)
            }
        }
        val checker = CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(engine),
            useETag = false,
            useLastModified = false,
        )

        val aggResult = checker.prefetchForIssuer(issuerCert = iacaCert, onlyTrusted = true, atTime = now)
        assertNotNull(aggResult)
        assertNull(aggResult.error)
        assertEquals(aggUri, aggResult.aggregationUri)
        assertEquals(listOf(jwtUri, cwtUri, idUri), aggResult.listUris)
        assertEquals(listOf(jwtUri, cwtUri, idUri), aggResult.fetchedUris)
        assertTrue(aggResult.failedUris.isEmpty())
        assertEquals(1, requestCounts[aggUri])
        assertEquals(1, requestCounts[jwtUri])
        assertEquals(1, requestCounts[cwtUri])
        assertEquals(1, requestCounts[idUri])

        // Subsequent check() calls hit cache without extra network requests
        val jwtCheck = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = jwtUri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.INVALID, jwtCheck.state)
        assertTrue(jwtCheck.isTrusted)
        assertEquals(aggUri, jwtCheck.aggregationUri)

        val cwtCheck = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 1, uri = cwtUri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
        )
        assertEquals(RevocationCheckState.SUSPENDED, cwtCheck.state)
        assertTrue(cwtCheck.isTrusted)
        assertEquals(aggUri, cwtCheck.aggregationUri)

        val idCheck = checker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = revokedId, uri = idUri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
        )
        assertEquals(RevocationCheckState.INVALID, idCheck.state)
        assertTrue(idCheck.isTrusted)
        assertEquals(aggUri, idCheck.aggregationUri)

        // Credentials carrying embedded status.certificate matching issuerCert must also hit prefetched cache
        val idCheckWithEmbeddedCert = checker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = revokedId, uri = idUri, certificate = iacaCert),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
        )
        assertEquals(RevocationCheckState.INVALID, idCheckWithEmbeddedCert.state)
        assertTrue(idCheckWithEmbeddedCert.isTrusted)
        assertEquals(aggUri, idCheckWithEmbeddedCert.aggregationUri)
        assertEquals(4, requestCounts.values.sum())

        // Negative: rogue embedded status.certificate must fail closed (onlyTrusted=true) and never hit trusted cache
        val roguePriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val rogueCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(roguePriv, Algorithm.ESP256),
            subject = X500Name.fromName("CN=Rogue IACA,C=US"),
            serial = ASN1Integer(999L),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
        val rogueStrict = checker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = revokedId, uri = idUri, certificate = rogueCert),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
        )
        assertEquals(RevocationCheckState.UNKNOWN, rogueStrict.state)
        assertFalse(rogueStrict.isTrusted)
        assertEquals(4, requestCounts.values.sum())

        val rogueAdvisory = checker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = revokedId, uri = idUri, certificate = rogueCert),
            issuerCert = iacaCert,
            onlyTrusted = false,
            atTime = now,
        )
        assertEquals(RevocationCheckState.INVALID, rogueAdvisory.state)
        assertFalse(rogueAdvisory.isTrusted)
    }

    @Test
    fun bypassCacheUpdatesExistingCacheEntry() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val uri = "https://issuer.example/status/bypass-cache"
        val validJwt = StatusList.Builder(1).build().compress().serializeAsJwt(dsKey, uri)
        val revokedJwt = StatusList.Builder(1).apply { addStatus(0, 1) }.build().compress().serializeAsJwt(dsKey, uri)

        var serveRevoked = false
        var fetchCount = 0
        val engine = MockEngine {
            fetchCount++
            respond(
                content = if (serveRevoked) revokedJwt else validJwt,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt"),
            )
        }
        val checker = CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(engine),
            useETag = false,
            useLastModified = false,
        )

        val first = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.VALID, first.state)
        assertEquals(1, fetchCount)

        serveRevoked = true
        val refreshed = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
            bypassCache = true,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.INVALID, refreshed.state)
        assertEquals(2, fetchCount)

        // Cached entry must now hold the updated list so bypassCache=false sees INVALID with 0 fetches
        val cachedAfterRefresh = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = uri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
            bypassCache = false,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.INVALID, cachedAfterRefresh.state)
        assertEquals(2, fetchCount)
    }

    @Test
    fun prefetchForIssuerAndAggregationUriSecurityAndNegativeCases() = runTest {
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val legitimateKey = createTestDsKey()
        val legitimateRoot = legitimateKey.certChain.certificates.last()
        val attackerKey = createTestDsKey()

        val aggUri = "https://issuer.example/aggregation"
        val iacaWithAggPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaWithAggCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(iacaWithAggPriv, Algorithm.ESP256),
            subject = X500Name.fromName("CN=IACA Agg,C=US"),
            serial = ASN1Integer(200L),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
            revocationAggregationUri = aggUri,
        )
        val badExtCert = buildX509Cert(
            publicKey = iacaWithAggPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(iacaWithAggPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(201L),
            subject = X500Name.fromName("CN=Bad Agg,C=US"),
            issuer = X500Name.fromName("CN=Bad Agg,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ) {
            addExtension(
                OID.ISO_23220_4_REVOCATION_AGGREGATION_URI.oid,
                false,
                ASN1.encode(ASN1String("   ", ASN1StringTag.UTF8_STRING.tag)),
            )
        }

        val evilAggUri = "https://evil.example/agg"
        val untrustedUri = "https://attacker.example/status/untrusted.jwt"
        val trustedUri = "https://issuer.example/status/trusted.jwt"
        val sharedIdUri = "https://issuer.example/shared-id-uri"
        val attackerJwt = StatusList.Builder(1).build()
            .compress(aggregationUri = evilAggUri)
            .serializeAsJwt(attackerKey, untrustedUri)
        val trustedJwt = StatusList.Builder(1).build()
            .compress(aggregationUri = null)
            .serializeAsJwt(legitimateKey, trustedUri)
        val idListBytes = IdentifierList(
            identifiers = setOf("aa".fromHex()),
            creationTime = now,
            expirationTime = now + 2.hours,
        ).serializeAsCwt(legitimateKey, sharedIdUri)

        val aggPartial = "https://issuer.example/agg-partial"
        val aggOverflow = "https://issuer.example/agg-overflow"
        val aggBadJson = "https://issuer.example/agg-bad-json"
        val aggBadType = "https://issuer.example/agg-bad-type"
        val aggHttp500 = "https://issuer.example/agg-500"
        val aggNonString = "https://issuer.example/agg-nonstring"
        val aggSharedId = "https://issuer.example/agg-shared-id"

        var fetchedCount = 0
        val engine = MockEngine { request ->
            fetchedCount++
            when (request.url.toString()) {
                untrustedUri -> respond(
                    content = attackerJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt"),
                )
                trustedUri -> respond(
                    content = trustedJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt"),
                )
                sharedIdUri -> respond(
                    content = idListBytes.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt"),
                )
                aggPartial -> respond(
                    content = buildJsonObject {
                        putJsonArray("status_lists") {
                            add(trustedUri)
                            add(untrustedUri)
                        }
                    }.toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                aggOverflow -> respond(
                    content = buildJsonObject {
                        putJsonArray("status_lists") {
                            add("https://issuer.example/a")
                            add("https://issuer.example/b")
                            add("https://issuer.example/c")
                        }
                    }.toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                aggBadJson -> respond(
                    content = "{not-json",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                aggBadType -> respond(
                    content = """{"status_lists": []}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString()),
                )
                aggNonString -> respond(
                    content = """{"status_lists": ["javascript:alert(1)"]}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                aggHttp500 -> respond(content = "err", status = HttpStatusCode.InternalServerError)
                aggSharedId -> respond(
                    content = buildJsonObject {
                        putJsonArray("status_lists") { add(sharedIdUri) }
                    }.toString(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                else -> respond(content = "missing", status = HttpStatusCode.NotFound)
            }
        }
        val checker = CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(engine),
            useETag = false,
            useLastModified = false,
        )

        // 1. prefetchForIssuer returns null when extension is absent, and returns error when malformed
        assertNull(checker.prefetchForIssuer(legitimateRoot, atTime = now))
        val badExtRes = checker.prefetchForIssuer(badExtCert, atTime = now)
        assertNotNull(badExtRes)
        assertNotNull(badExtRes.error)

        // 2. Untrusted token's aggregation_uri must NOT be surfaced when isTrusted = false
        val untrustedRes = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = untrustedUri, certificate = null),
            issuerCert = null,
            onlyTrusted = false,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.VALID, untrustedRes.state)
        assertFalse(untrustedRes.isTrusted)
        assertNull(untrustedRes.aggregationUri)

        val untrustedWithIacaExt = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = untrustedUri, certificate = null),
            issuerCert = iacaWithAggCert,
            onlyTrusted = false,
            atTime = now,
            preferJwt = true,
        )
        assertFalse(untrustedWithIacaExt.isTrusted)
        assertEquals(aggUri, untrustedWithIacaExt.aggregationUri)

        // 3. Invalid inputs & negative aggregation responses
        assertNotNull(checker.prefetchFromAggregationUri("ftp://issuer.example/agg", iacaWithAggCert).error)
        assertIs<InvalidRequestException>(
            checker.prefetchFromAggregationUri(aggPartial, issuerCert = null, onlyTrusted = true).error
        )
        assertNotNull(checker.prefetchFromAggregationUri(aggHttp500, legitimateRoot, atTime = now).error)
        assertNotNull(checker.prefetchFromAggregationUri(aggBadType, legitimateRoot, atTime = now).error)
        assertNotNull(checker.prefetchFromAggregationUri(aggBadJson, legitimateRoot, atTime = now).error)
        assertNotNull(checker.prefetchFromAggregationUri(aggNonString, legitimateRoot, atTime = now).error)

        val countBeforeOverflow = fetchedCount
        val overflowRes = checker.prefetchFromAggregationUri(
            aggregationUri = aggOverflow,
            issuerCert = legitimateRoot,
            atTime = now,
            maxLists = 2,
        )
        assertNotNull(overflowRes.error)
        assertTrue(overflowRes.fetchedUris.isEmpty())
        assertEquals(countBeforeOverflow + 1, fetchedCount)

        // 4. Partial success: trusted list succeeds while untrusted list lands in failedUris
        val partialRes = checker.prefetchFromAggregationUri(aggPartial, legitimateRoot, onlyTrusted = true, atTime = now)
        assertNull(partialRes.error)
        assertEquals(listOf(trustedUri), partialRes.fetchedUris)
        assertTrue(partialRes.failedUris.containsKey(untrustedUri))

        // 5. Cross-type cache mismatch (IdentifierList cached under sharedIdUri checked as StatusList)
        val sharedPrefetch = checker.prefetchFromAggregationUri(
            aggSharedId,
            legitimateRoot,
            onlyTrusted = true,
            atTime = now,
        )
        assertNull(sharedPrefetch.error)
        assertEquals(listOf(sharedIdUri), sharedPrefetch.fetchedUris)
        val crossTypeCheck = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = sharedIdUri, certificate = null),
            issuerCert = legitimateRoot,
            onlyTrusted = true,
            atTime = now,
            bypassCache = false,
        )
        assertEquals(RevocationCheckState.UNKNOWN, crossTypeCheck.state)
        assertFalse(crossTypeCheck.isTrusted)
        assertNotNull(crossTypeCheck.error)
    }

    @Test
    fun headerlessAndSpoofedOversizedStreamsAbortEarly() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)

        val aggHeaderlessUri = "https://issuer.example/agg-oversized-headerless"
        val aggSpoofedUri = "https://issuer.example/agg-oversized-spoofed"
        val statusHeaderlessUri = "https://issuer.example/status-oversized-headerless"
        val statusSpoofedUri = "https://issuer.example/status-oversized-spoofed"

        val oversizedAggBytes = ByteArray(2 * 1024 * 1024 + 1024) { '{'.code.toByte() }
        val oversizedStatusBytes = ByteArray(16 * 1024 * 1024 + 1024) { 0x41 }

        val engine = MockEngine { req ->
            when (req.url.toString()) {
                aggHeaderlessUri -> {
                    // Stream in 64 KiB chunks without Content-Length and verify consumer cancels mid-stream.
                    val ch = ByteChannel(autoFlush = true)
                    backgroundScope.launch {
                        val chunk = ByteArray(64 * 1024) { '{'.code.toByte() }
                        try {
                            repeat(40) {
                                ch.writeFully(chunk)
                            }
                            ch.close()
                        } catch (_: Throwable) {
                            // Expected when bounded reader closes/cancels after exceeding 2 MiB.
                        }
                    }
                    respond(
                        content = ch,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                    )
                }
                aggSpoofedUri -> respond(
                    content = ByteReadChannel(oversizedAggBytes),
                    status = HttpStatusCode.OK,
                    headers = headersOf(
                        HttpHeaders.ContentType to listOf(ContentType.Application.Json.toString()),
                        HttpHeaders.ContentLength to listOf("64"),
                    ),
                )
                statusHeaderlessUri -> respond(
                    content = ByteReadChannel(oversizedStatusBytes),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+cwt"),
                )
                statusSpoofedUri -> respond(
                    content = ByteReadChannel(oversizedStatusBytes),
                    status = HttpStatusCode.OK,
                    headers = headersOf(
                        HttpHeaders.ContentType to listOf("application/statuslist+jwt"),
                        HttpHeaders.ContentLength to listOf("128"),
                    ),
                )
                else -> respond(content = "not found", status = HttpStatusCode.NotFound)
            }
        }

        val checker = CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(engine),
            useETag = false,
            useLastModified = false,
        )

        val aggHeaderlessRes = checker.prefetchFromAggregationUri(
            aggregationUri = aggHeaderlessUri,
            issuerCert = iacaCert,
            atTime = now,
        )
        assertNotNull(aggHeaderlessRes.error)
        assertTrue(aggHeaderlessRes.error.message?.contains("maximum size") == true)

        val aggSpoofedRes = checker.prefetchFromAggregationUri(
            aggregationUri = aggSpoofedUri,
            issuerCert = iacaCert,
            atTime = now,
        )
        assertNotNull(aggSpoofedRes.error)
        assertTrue(aggSpoofedRes.error.message?.contains("maximum size") == true)

        val statusHeaderlessRes = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = statusHeaderlessUri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.UNKNOWN, statusHeaderlessRes.state)
        assertFalse(statusHeaderlessRes.isTrusted)
        assertTrue(statusHeaderlessRes.error?.message?.contains("maximum size") == true)

        val statusSpoofedRes = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = statusSpoofedUri, certificate = null),
            issuerCert = iacaCert,
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.UNKNOWN, statusSpoofedRes.state)
        assertFalse(statusSpoofedRes.isTrusted)
        assertTrue(statusSpoofedRes.error?.message?.contains("maximum size") == true)
    }

    @Test
    fun stalledRevocationFetchesTimeOutWithoutHttpTimeoutPlugin() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)

        val bareClient = HttpClient(MockEngine {
            CompletableDeferred<Unit>().await()
            error("unreachable")
        })
        try {
            for (badTimeout in listOf(Duration.ZERO, (-1).seconds, Duration.INFINITE)) {
                assertFailsWith<IllegalArgumentException> {
                    CachingRevocationChecker(
                        storage = EphemeralStorage(),
                        httpClient = bareClient,
                        httpTimeout = badTimeout,
                    )
                }
            }

            val checker = CachingRevocationChecker(
                storage = EphemeralStorage(),
                httpClient = bareClient,
                httpTimeout = 100.milliseconds,
                useETag = false,
                useLastModified = false,
            )

            val aggResult = checker.prefetchFromAggregationUri(
                aggregationUri = "https://issuer.example/agg-stalled",
                issuerCert = iacaCert,
                atTime = now,
            )
            assertNotNull(aggResult.error)
            assertTrue(aggResult.error.message.orEmpty().contains("timed out"))

            val checkResult = checker.check(
                revocationStatus = RevocationStatus.StatusList(
                    idx = 0,
                    uri = "https://issuer.example/status-stalled",
                    certificate = null,
                ),
                issuerCert = iacaCert,
                onlyTrusted = true,
                atTime = now,
            )
            assertEquals(RevocationCheckState.UNKNOWN, checkResult.state)
            assertFalse(checkResult.isTrusted)
            assertTrue(checkResult.error?.message.orEmpty().contains("timed out"))
        } finally {
            bareClient.close()
        }
    }

    @Test
    fun combinedRevocationChecksFailClosedAcrossAllStates() = runTest {
        val trustedDsKey = createTestDsKey()
        val trustedRoot = trustedDsKey.certChain.certificates.last()
        val untrustedDsKey = createTestDsKey()
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)

        val statusUri = "https://issuer.example/status/combined"
        val idUri = "https://issuer.example/idlist/combined"
        val unknownStatusUri = "https://issuer.example/status/missing"
        val unknownIdUri = "https://issuer.example/idlist/missing"
        val untrustedStatusUri = "https://issuer.example/status/untrusted"
        val untrustedIdUri = "https://issuer.example/idlist/untrusted"

        val validIdx = 0
        val invalidIdx = 1
        val suspendedIdx = 2
        val validId = "01020304".fromHex()
        val invalidId = "deadbeef".fromHex()

        val statusBuilder = StatusList.Builder(2).apply {
            addStatus(validIdx, 0)
            addStatus(invalidIdx, 1)
            addStatus(suspendedIdx, 2)
        }
        val statusCwt = statusBuilder.build().compress().serializeAsCwt(trustedDsKey, statusUri)
        val untrustedStatusCwt = statusBuilder.build().compress().serializeAsCwt(untrustedDsKey, untrustedStatusUri)
        val idCwt = IdentifierList(setOf(invalidId), creationTime = now, expirationTime = now + 1.hours)
            .serializeAsCwt(trustedDsKey, idUri)
        val untrustedIdCwt = IdentifierList(setOf(invalidId), creationTime = now, expirationTime = now + 1.hours)
            .serializeAsCwt(untrustedDsKey, untrustedIdUri)

        val engine = MockEngine { req ->
            when (req.url.toString()) {
                statusUri -> respond(
                    content = statusCwt.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+cwt"),
                )
                untrustedStatusUri -> respond(
                    content = untrustedStatusCwt.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+cwt"),
                )
                idUri -> respond(
                    content = idCwt.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt"),
                )
                untrustedIdUri -> respond(
                    content = untrustedIdCwt.toByteArray(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt"),
                )
                else -> respond(content = "missing", status = HttpStatusCode.NotFound)
            }
        }
        val checker = CachingRevocationChecker(EphemeralStorage(), HttpClient(engine))

        // VALID + VALID (both trusted) -> VALID, trusted=true.
        val bothValid = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.VALID, bothValid.state)
        assertTrue(bothValid.isTrusted)

        // VALID + VALID (one untrusted with onlyTrusted=false) -> VALID, trusted=false.
        val oneUntrusted = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, untrustedIdUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = false,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.VALID, oneUntrusted.state)
        assertFalse(oneUntrusted.isTrusted)

        val statusUntrusted = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, untrustedStatusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = false,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.VALID, statusUntrusted.state)
        assertFalse(statusUntrusted.isTrusted)

        // INVALID + VALID -> INVALID.
        val invalidPlusValid = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(invalidIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.INVALID, invalidPlusValid.state)
        assertTrue(invalidPlusValid.isTrusted)

        // VALID + INVALID -> INVALID.
        val validPlusInvalid = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(invalidId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.INVALID, validPlusInvalid.state)
        assertTrue(validPlusInvalid.isTrusted)

        // SUSPENDED + VALID -> SUSPENDED.
        val suspendedPlusValid = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(suspendedIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.SUSPENDED, suspendedPlusValid.state)
        assertTrue(suspendedPlusValid.isTrusted)

        // UNKNOWN + VALID -> UNKNOWN.
        val unknownPlusValid = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, unknownStatusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.UNKNOWN, unknownPlusValid.state)
        assertFalse(unknownPlusValid.isTrusted)

        // VALID + UNKNOWN -> UNKNOWN.
        val validPlusUnknown = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, unknownIdUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.UNKNOWN, validPlusUnknown.state)
        assertFalse(validPlusUnknown.isTrusted)

        // UNKNOWN + INVALID -> INVALID.
        val unknownPlusInvalid = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, unknownStatusUri, null),
                identifierList = RevocationStatus.IdentifierList(invalidId, idUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.INVALID, unknownPlusInvalid.state)
        assertTrue(unknownPlusInvalid.isTrusted)

        // SUSPENDED + UNKNOWN -> SUSPENDED.
        val suspendedPlusUnknown = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(suspendedIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, unknownIdUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.SUSPENDED, suspendedPlusUnknown.state)
        assertTrue(suspendedPlusUnknown.isTrusted)

        // onlyTrusted=true with one untrusted-signature leg -> UNKNOWN, isTrusted=false.
        val trustedPlusUntrustedStrict = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(validId, untrustedIdUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.UNKNOWN, trustedPlusUntrustedStrict.state)
        assertFalse(trustedPlusUntrustedStrict.isTrusted)

        // onlyTrusted=false with untrusted INVALID leg + trusted VALID leg -> INVALID, isTrusted=false.
        val validTrustedPlusInvalidUntrusted = checker.check(
            revocationStatus = RevocationStatus.Combined(
                statusList = RevocationStatus.StatusList(validIdx, statusUri, null),
                identifierList = RevocationStatus.IdentifierList(invalidId, untrustedIdUri, null),
            ),
            issuerCert = trustedRoot,
            onlyTrusted = false,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.INVALID, validTrustedPlusInvalidUntrusted.state)
        assertFalse(validTrustedPlusInvalidUntrusted.isTrusted)
    }
}
