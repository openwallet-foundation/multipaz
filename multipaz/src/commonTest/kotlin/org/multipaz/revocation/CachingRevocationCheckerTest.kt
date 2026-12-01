package org.multipaz.revocation

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.document.DocumentStore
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
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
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
                content = cwt,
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
                content = cwt,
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
        val revokedId = ByteString("11223344".fromHex())
        val validId = ByteString("55667788".fromHex())
        val identifierList = IdentifierList(setOf(revokedId))
        val uri = "https://issuer.example/identifierlists/1"
        val validCwt = identifierList.serializeAsCwt(dsKey, uri)
        val wrongSubCwt = identifierList.serializeAsCwt(dsKey, "https://issuer.example/identifierlists/other")

        val validEngine = MockEngine {
            respond(
                content = validCwt,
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
                content = wrongSubCwt,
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
        val revokedId = ByteString("deadbeef".fromHex())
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
        val encodedList = StatusList.Builder(1).build().compress().compressedStatusList.toByteArray().toBase64Url()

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
}
