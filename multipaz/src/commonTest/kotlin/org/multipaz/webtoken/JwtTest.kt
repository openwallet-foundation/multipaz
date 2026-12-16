package org.multipaz.webtoken

import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.rpc.backend.Configuration
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.storage.Storage
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.CwtTest.FakeClock
import kotlin.reflect.KClass
import kotlin.reflect.cast
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class JwtTest {
    private val clock = FakeClock()
    private lateinit var privateTrustedKey: EcPrivateKey
    private lateinit var trustedKey: EcPublicKey
    private lateinit var trustedKeyJwk: JsonObject

    private lateinit var trustedCert: X509Cert

    // On Kotlin/JS, @BeforeTest using runTest is broken. Work around.
    private fun runTestWithSetup(block: suspend TestScope.() -> Unit) = runTest { setup(); block() }

    private suspend fun setup() {
        privateTrustedKey = Crypto.createEcPrivateKey(EcCurve.P256)
        trustedKey = privateTrustedKey.publicKey
        trustedKeyJwk = trustedKey.toJwk()
        trustedCert = X509Cert.Builder(
            publicKey = trustedKey,
            signingKey = AsymmetricKey.anonymous(
                privateKey = Crypto.createEcPrivateKey(EcCurve.P384),
                algorithm = EcCurve.P384.defaultSigningAlgorithm
            ),
            serialNumber = ASN1Integer(57),
            subject = X500Name.fromName("CN=test-root"),
            issuer = X500Name.fromName("CN=test-ca"),
            validFrom = clock.now() - 10.days,
            validUntil = clock.now() + 100.days
        ).build()
    }

    @Test
    fun testSimple() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey)
        validateJwt(
            jwt, "test", privateTrustedKey.publicKey, atTime = clock.now(), checks = mapOf(
                WebTokenCheck.IDENT to TEST_JTI,
                WebTokenCheck.SUB to TEST_SUB,
                WebTokenCheck.ISS to TEST_ISS,
                WebTokenCheck.AUD to TEST_AUD,
                WebTokenCheck.NONCE to TEST_NONCE,
                WebTokenCheck.IDENT to "space1"
            )
        )
    }

    @Test
    fun testExpirationExp() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey)
        clock.advance(2.minutes)
        try {
            validateJwt(jwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
            fail()
        } catch (err: InvalidRequestException) {
            assertTrue(err.message!!.lowercase().contains("expired"))
        }
    }

    @Test
    fun testExpirationIat() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey, exp = null, iat = clock.now())
        validateJwt(jwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        clock.advance(2.minutes)
        validateJwt(jwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        try {
            validateJwt(
                jwt, "test", privateTrustedKey.publicKey,
                atTime = clock.now(), maxValidity = 1.minutes
            )
            fail()
        } catch (err: InvalidRequestException) {
            assertTrue(err.message!!.lowercase().contains("expired"))
        }
    }

    @Test
    fun testClockSkewLarge() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey, exp = null, iat = clock.now() + 30.seconds)
        try {
            validateJwt(
                jwt, "test", privateTrustedKey.publicKey,
                atTime = clock.now(), maxValidity = 1.minutes
            )
            fail()
        } catch (err: InvalidRequestException) {
            assertTrue(err.message!!.lowercase().contains("future"))
        }
    }

    @Test
    fun testClockSkewSmall() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey, exp = null, iat = clock.now() + 1.seconds)
        validateJwt(jwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
    }

    @Test
    fun testReplay() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey)
        validateJwt(
            jwt, "test", privateTrustedKey.publicKey, atTime = clock.now(),
            checks = mapOf(WebTokenCheck.IDENT to "jti-space1")
        )
        try {
            validateJwt(
                jwt, "test", privateTrustedKey.publicKey, atTime = clock.now(),
                checks = mapOf(WebTokenCheck.IDENT to "jti-space1")
            )
            fail()
        } catch (err: InvalidRequestException) {
            assertTrue(err.message!!.lowercase().contains("jti"))
        }
        validateJwt(
            jwt, "test", privateTrustedKey.publicKey, atTime = clock.now(),
            checks = mapOf(WebTokenCheck.IDENT to "jti-space2")
        )
        clock.advance(2.minutes)
        val newJwt = makeJwt(privateTrustedKey)
        validateJwt(
            newJwt, "test", privateTrustedKey.publicKey, atTime = clock.now(),
            checks = mapOf(WebTokenCheck.IDENT to "jti-space1")
        )
    }

    @Test
    fun testTrustIssKid() = runBackendTest {
        val jwt = makeJwt(privateTrustedKey, iss = "test-iss", kid = "test-kid")
        validateJwt(
            jwt, "test", publicKey = null, atTime = clock.now(),
            checks = mapOf(WebTokenCheck.TRUST to "iss_kid")
        )
    }

    @Test
    fun testTrustX5C() = runBackendTest {
        val x5cKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val cert = X509Cert.Builder(
            publicKey = x5cKey.publicKey,
            signingKey = AsymmetricKey.anonymous(
                privateKey = privateTrustedKey,
                algorithm = privateTrustedKey.curve.defaultSigningAlgorithm
            ),
            serialNumber = ASN1Integer(2),
            subject = X500Name.fromName("CN=test-x5c-leaf"),
            issuer = X500Name.fromName("CN=test-x5c"),
            validFrom = clock.now() - 1.days,
            validUntil = clock.now() + 1.days
        ).build()
        val root = X509Cert.Builder(
            publicKey = trustedKey,
            signingKey = AsymmetricKey.anonymous(
                privateKey = privateTrustedKey,
                algorithm = privateTrustedKey.curve.defaultSigningAlgorithm
            ),
            serialNumber = ASN1Integer(57),
            subject = X500Name.fromName("CN=test-x5c"),
            issuer = X500Name.fromName("CN=test-x5c"),
            validFrom = clock.now() - 10.days,
            validUntil = clock.now() + 100.days
        ).build()
        val chain = X509CertChain(listOf(cert, root))
        val jwt = makeJwt(x5cKey, iss = "test-x5c-leaf", x5c = chain)
        validateJwt(
            jwt, "test", publicKey = null, atTime = clock.now(),
            checks = mapOf(WebTokenCheck.TRUST to "x5c")
        )
    }

    @Test
    fun testCriticalHeaderRejection() = runBackendTest {
        // Control: non-critical unknown header parameter is accepted
        val nonCritJwt = makeJwt(
            privateTrustedKey,
            extraHeader = { put("urn:example:non-critical", true) }
        )
        validateJwt(nonCritJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())

        // Unsupported critical extension is rejected with InvalidRequestException
        val critJwt = makeJwt(
            privateTrustedKey,
            extraHeader = {
                putJsonArray("crit") { add("urn:example:never-understood") }
                put("urn:example:never-understood", true)
            }
        )
        try {
            validateJwt(critJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
            fail()
        } catch (err: InvalidRequestException) {
            assertTrue(err.message!!.contains("crit"))
        }

        // Empty crit array is rejected
        val emptyCritJwt = makeJwt(
            privateTrustedKey,
            extraHeader = { putJsonArray("crit") {} }
        )
        try {
            validateJwt(emptyCritJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
            fail()
        } catch (err: InvalidRequestException) {
            assertTrue(err.message!!.contains("crit"))
        }
    }

    @Test
    fun testNbfValidation() = runBackendTest {
        // Past nbf is accepted
        val pastNbfJwt = makeJwt(privateTrustedKey, nbf = clock.now() - 1.minutes)
        validateJwt(pastNbfJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())

        // nbf within 5s clock skew is accepted
        val smallSkewNbfJwt = makeJwt(privateTrustedKey, nbf = clock.now() + 3.seconds)
        validateJwt(smallSkewNbfJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())

        // Future nbf (> 5s skew) with exp present is rejected
        val futureNbfJwt = makeJwt(
            privateTrustedKey,
            nbf = clock.now() + 1.hours,
            exp = clock.now() + 2.hours,
        )
        val futureNbfErr = assertFailsWith<InvalidRequestException> {
            validateJwt(futureNbfJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }
        assertTrue(futureNbfErr.message!!.contains("nbf"))

        // Future nbf without exp (using iat) is rejected
        val futureNbfNoExpJwt = makeJwt(
            privateTrustedKey,
            exp = null,
            iat = clock.now(),
            nbf = clock.now() + 1.hours,
        )
        assertFailsWith<InvalidRequestException> {
            validateJwt(futureNbfNoExpJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }

        // Future nbf is still rejected when maxValidity is Duration.INFINITE
        assertFailsWith<InvalidRequestException> {
            validateJwt(
                futureNbfJwt,
                "test",
                privateTrustedKey.publicKey,
                maxValidity = Duration.INFINITE,
                atTime = clock.now(),
            )
        }

        // exp before nbf is rejected
        val expBeforeNbfJwt = makeJwt(
            privateTrustedKey,
            nbf = clock.now() - 1.minutes,
            exp = clock.now() - 2.minutes,
        )
        assertFailsWith<InvalidRequestException> {
            validateJwt(expBeforeNbfJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }
    }

    @Test
    fun testFutureIatWithExpAndInfiniteValidity() = runBackendTest {
        // iat within 5s clock skew with exp present is accepted
        val skewIatJwt = makeJwt(
            privateTrustedKey,
            iat = clock.now() + 3.seconds,
            exp = clock.now() + 2.hours,
        )
        validateJwt(skewIatJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())

        // Future iat (> 5s skew) with exp present is rejected
        val futureIatJwt = makeJwt(
            privateTrustedKey,
            iat = clock.now() + 1.hours,
            exp = clock.now() + 2.hours,
        )
        val err = assertFailsWith<InvalidRequestException> {
            validateJwt(futureIatJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }
        assertTrue(err.message!!.contains("iat"))

        // Future iat is still rejected when maxValidity is Duration.INFINITE
        assertFailsWith<InvalidRequestException> {
            validateJwt(
                futureIatJwt,
                "test",
                privateTrustedKey.publicKey,
                maxValidity = Duration.INFINITE,
                atTime = clock.now(),
            )
        }
    }

    @Test
    fun testNumericDateFloatAndMalformedClaims() = runBackendTest {
        val nowSec = clock.now().epochSeconds.toDouble()
        // Floating-point NumericDate values are accepted when valid
        val validFloatJwt = makeJwt(
            privateTrustedKey,
            exp = null,
            extraBody = {
                put("nbf", nowSec - 0.5)
                put("iat", nowSec - 0.5)
                put("exp", nowSec + 60.5)
            }
        )
        validateJwt(validFloatJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())

        // Future floating-point nbf is rejected
        val futureFloatNbfJwt = makeJwt(
            privateTrustedKey,
            exp = clock.now() + 2.hours,
            extraBody = { put("nbf", nowSec + 10.5) }
        )
        assertFailsWith<InvalidRequestException> {
            validateJwt(futureFloatNbfJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }

        // Expired floating-point exp is rejected
        val expiredFloatExpJwt = makeJwt(
            privateTrustedKey,
            exp = null,
            extraBody = { put("exp", nowSec - 0.5) }
        )
        assertFailsWith<InvalidRequestException> {
            validateJwt(expiredFloatExpJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }

        // Malformed time claims (string, null, bool, object, out-of-range double) reject with InvalidRequestException
        val malformedPayloads = listOf<JsonObjectBuilder.() -> Unit>(
            { put("nbf", "not-a-number") },
            { put("nbf", JsonNull) },
            { put("nbf", true) },
            { putJsonObject("nbf") {} },
            { put("nbf", 1e18) },
            { put("iat", "not-a-number") },
            { put("iat", JsonNull) },
        )
        for (bodyPatch in malformedPayloads) {
            val badJwt = makeJwt(privateTrustedKey, extraBody = bodyPatch)
            assertFailsWith<InvalidRequestException> {
                validateJwt(badJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
            }
        }
        val badExpJwt = makeJwt(
            privateTrustedKey,
            exp = null,
            extraBody = { put("exp", "not-a-number") }
        )
        assertFailsWith<InvalidRequestException> {
            validateJwt(badExpJwt, "test", privateTrustedKey.publicKey, atTime = clock.now())
        }
    }

    private suspend fun makeJwt(
        privateKey: EcPrivateKey,
        typ: String = TEST_TYP,
        iss: String? = TEST_ISS,
        aud: String? = TEST_AUD,
        sub: String? = TEST_SUB,
        exp: Instant? = clock.now() + 1.minutes,
        jti: String? = TEST_JTI,
        nonce: String? = TEST_NONCE,
        iat: Instant? = null,
        nbf: Instant? = null,
        x5c: X509CertChain? = null,
        kid: String? = null,
        extraHeader: JsonObjectBuilder.() -> Unit = {},
        extraBody: JsonObjectBuilder.() -> Unit = {},
    ): String {
        val alg = privateKey.curve.defaultSigningAlgorithmFullySpecified
        val header = buildJsonObject {
            put("typ", typ)
            put("alg", alg.joseAlgorithmIdentifier)
            if (kid != null) {
                put("kid", kid)
            }
            if (x5c != null) {
                put("x5c", x5c.toX5c(excludeRoot = true))
            }
            extraHeader()
        }.toString().encodeToByteString().toBase64Url()
        val body = buildJsonObject {
            if (iss != null) {
                put("iss", iss)
            }
            if (aud != null) {
                put("aud", aud)
            }
            if (sub != null) {
                put("sub", sub)
            }
            if (exp != null) {
                put("exp", exp.epochSeconds)
            }
            if (iat != null) {
                put("iat", iat.epochSeconds)
            }
            if (nbf != null) {
                put("nbf", nbf.epochSeconds)
            }
            if (jti != null) {
                put("jti", jti)
            }
            if (nonce != null) {
                put("nonce", nonce)
            }
            extraBody()
        }.toString().encodeToByteString().toBase64Url()
        val message = "$header.$body"
        val sig = Crypto.sign(privateKey, alg, message.encodeToByteString())
        return "$message.${sig.toCoseEncoded().toBase64Url()}"
    }

    private fun runBackendTest(body: suspend TestScope.() -> Unit) =
        runTestWithSetup {
            withContext(TestBackendEnvironment()) {
                body()
            }
        }

    inner class TestConfiguration(): Configuration {
        override fun getValue(key: String): String? {
            if (key == "iss_kid") {
                return buildJsonObject {
                    put("test-iss#test-kid", trustedKeyJwk)
                }.toString()
            }
            if (key == "x5c") {
                return buildJsonObject {
                    put("test-$key", trustedCert.encoded.toBase64())
                }.toString()
            }
            return null
        }
    }

    inner class TestBackendEnvironment(): BackendEnvironment {
        private val configuration = TestConfiguration()
        private val storage: Storage = EphemeralStorage(clock)
        override fun <T : Any> getInterface(clazz: KClass<T>): T? {
            return clazz.cast(when (clazz) {
                Configuration::class -> configuration
                Storage::class -> storage
                else -> return null
            })
        }
    }

    class FakeClock: Clock {
        private var instant = Instant.Companion.parse("2025-06-10T22:30:00Z")

        fun advance(duration: Duration) {
            instant += duration
        }

        override fun now(): Instant = instant
    }

    companion object {
        const val TEST_TYP = "test-typ"
        const val TEST_ISS = "test-iss"
        const val TEST_AUD = "test-aud"
        const val TEST_SUB = "test-sub"
        const val TEST_NONCE = "test-nonce"
        const val TEST_JTI = "test-jti"
    }
}