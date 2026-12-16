package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1BitString
import org.multipaz.asn1.ASN1Boolean
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.toHex
import org.multipaz.util.truncateToWholeSeconds
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class X509CertChainTests {
    val now = Clock.System.now()
    val validFrom = (now - 1.days).truncateToWholeSeconds()
    val validUntil = (now + 2.days).truncateToWholeSeconds()
    lateinit var rootKey: AsymmetricKey
    lateinit var intermediateKey: AsymmetricKey
    lateinit var leafKey: AsymmetricKey

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private suspend fun initKeys() {
        rootKey = AsymmetricKey.ephemeral()
        intermediateKey = AsymmetricKey.ephemeral()
        leafKey = AsymmetricKey.ephemeral()
    }

    @Test
    fun testVerifyBasic() = runTest {
        initKeys()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 1)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val intermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Intermediate"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = intermediateKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediateCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCert)
        }

        X509CertChain(listOf(leafCert, intermediateCert, rootCert)).validate(now)

        // Negative tests: In the reverse order, it shouldn't validate
        // NB: signatures are always validated first
        assertFailsWith(X509CertChainValidationException.Signature::class) {
            X509CertChain(listOf(rootCert, intermediateCert)).validate(now)
        }
        assertFailsWith(X509CertChainValidationException.Signature::class) {
            X509CertChain(listOf(intermediateCert, leafCert)).validate(now)
        }
        assertFailsWith(X509CertChainValidationException.Signature::class) {
            X509CertChain(listOf(rootCert, leafCert)).validate(now)
        }
    }

    @Test
    fun testVerifySubjectIssuer() = runTest {
        initKeys()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = X500Name.fromName("CN=Foobar"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        assertFailsWith(X509CertChainValidationException.SubjectIssuerMismatch::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }
    }

    @Test
    fun testVerifyExpiration() = runTest {
        initKeys()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = now - 1.seconds,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        assertFailsWith(X509CertChainValidationException.Expired::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }
    }

    @Test
    fun testVerifyNotYetValid() = runTest {
        initKeys()
        val now = Clock.System.now()
        val validFrom = (now - 1.days).truncateToWholeSeconds()
        val validUntil = (now + 2.days).truncateToWholeSeconds()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = rootCert.subject,
            validFrom = now + 1.seconds,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        assertFailsWith(X509CertChainValidationException.NotYetValid::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }
    }

    @Test
    fun testVerifyBasicConstraints() = runTest {
        initKeys()
        val now = Clock.System.now()
        val validFrom = (now - 1.days).truncateToWholeSeconds()
        val validUntil = (now + 2.days).truncateToWholeSeconds()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        assertFailsWith(X509CertChainValidationException.BasicConstraintsMissing::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }

        X509CertChain(listOf(leafCert, rootCert)).validate(now, requireBasicConstraints = false)
    }

    @Test
    fun testVerifyBasicConstraintsCA() = runTest {
        initKeys()
        val now = Clock.System.now()
        val validFrom = (now - 1.days).truncateToWholeSeconds()
        val validUntil = (now + 2.days).truncateToWholeSeconds()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setBasicConstraints(ca = false, pathLenConstraint = 0)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        assertFailsWith(X509CertChainValidationException.BasicConstraintsNotCA::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }

        assertFailsWith(X509CertChainValidationException.BasicConstraintsNotCA::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }
    }

    @Test
    fun testVerifyPathLength() = runTest {
        initKeys()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val intermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Intermediate"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = intermediateKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediateCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCert)
        }

        assertFailsWith(X509CertChainValidationException.BasicConstraintsPathLength::class) {
            X509CertChain(listOf(leafCert, intermediateCert, rootCert)).validate(now)
        }
    }

    @Test
    fun testVerifyKeyUsage() = runTest {
        initKeys()
        val now = Clock.System.now()
        val validFrom = (now - 1.days).truncateToWholeSeconds()
        val validUntil = (now + 2.days).truncateToWholeSeconds()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        assertFailsWith(X509CertChainValidationException.KeyUsageMissing::class) {
            X509CertChain(listOf(leafCert, rootCert)).validate(now)
        }
    }

    @Test
    fun testVerifyWithBothEcAndRsaKeys() = runTest {
        // This is the Web PKI certificate chain for www.multipaz.org as of late Dec 2025.
        // It includes certificates with both RSA and EC keys.
        val multipazOrgCertChain = X509CertChain(certificates = listOf(
            X509Cert.fromPem(
                """
                    -----BEGIN CERTIFICATE-----
                    MIIDjDCCAxOgAwIBAgISBjEjL0KsOxG2UNR/d0/YmQf0MAoGCCqGSM49BAMDMDIx
                    CzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQswCQYDVQQDEwJF
                    ODAeFw0yNTEyMjUxNjIxMjZaFw0yNjAzMjUxNjIxMjVaMBsxGTAXBgNVBAMTEHd3
                    dy5tdWx0aXBhei5vcmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARh+nleShTg
                    TjNQTM6X3n7Z0MyG9b80+8Hh+OjINsDeJh32obHyOITnabVRc+sGtMjjpHc+hDjJ
                    6mycC55vSB01o4ICHjCCAhowDgYDVR0PAQH/BAQDAgeAMB0GA1UdJQQWMBQGCCsG
                    AQUFBwMBBggrBgEFBQcDAjAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBStjI5l1SkZ
                    bY3Gqt6jHxdjMSQOajAfBgNVHSMEGDAWgBSPDROi9i5+0VBsMxg4XVmOI3KRyjAy
                    BggrBgEFBQcBAQQmMCQwIgYIKwYBBQUHMAKGFmh0dHA6Ly9lOC5pLmxlbmNyLm9y
                    Zy8wGwYDVR0RBBQwEoIQd3d3Lm11bHRpcGF6Lm9yZzATBgNVHSAEDDAKMAgGBmeB
                    DAECATAuBgNVHR8EJzAlMCOgIaAfhh1odHRwOi8vZTguYy5sZW5jci5vcmcvMTE3
                    LmNybDCCAQMGCisGAQQB1nkCBAIEgfQEgfEA7wB2AMs49xWJfIShRF9bwd37yW7y
                    mlnNRwppBYWwyxTDFFjnAAABm1aGPZMAAAQDAEcwRQIgVSwcD9t/+WEcDLX8MG1N
                    VIZK8+i1mSGxUIYSl7MzAkwCIQDY3uft10sgc5EouK27Cd8+Ph7YqQw9obwyH5ej
                    LQKoqQB1ANFuqaVoB35mNaA/N6XdvAOlPEESFNSIGPXpMbMjy5UEAAABm1aGPlgA
                    AAQDAEYwRAIgLlYXPn2R4uBfeXlvD8yeM8BX/g5u74CZBEGauikpdEECIFEthLlE
                    vsm3z5Fz8Bd/m8lxeeaPJTUstRrYwTeldq2IMAoGCCqGSM49BAMDA2cAMGQCMBlf
                    iEEuWaCxLyb/xFAqJG5eubVwTlIxZPHw9Ok4gxkJU5I7MwKbn5EqR0+I6DN3igIw
                    IKt/FAH6/fkbJHzFJNLKKjWX8yC6M5TJ9tXyOxttbYLowx/Qt1QjY1KLoR8ruq/b
                    -----END CERTIFICATE-----
                """.trimIndent()
            ),
            X509Cert.fromPem(
                """
                    -----BEGIN CERTIFICATE-----
                    MIIEVjCCAj6gAwIBAgIQY5WTY8JOcIJxWRi/w9ftVjANBgkqhkiG9w0BAQsFADBP
                    MQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFy
                    Y2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMTAeFw0yNDAzMTMwMDAwMDBa
                    Fw0yNzAzMTIyMzU5NTlaMDIxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBF
                    bmNyeXB0MQswCQYDVQQDEwJFODB2MBAGByqGSM49AgEGBSuBBAAiA2IABNFl8l7c
                    S7QMApzSsvru6WyrOq44ofTUOTIzxULUzDMMNMchIJBwXOhiLxxxs0LXeb5GDcHb
                    R6EToMffgSZjO9SNHfY9gjMy9vQr5/WWOrQTZxh7az6NSNnq3u2ubT6HTKOB+DCB
                    9TAOBgNVHQ8BAf8EBAMCAYYwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMB
                    MBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFI8NE6L2Ln7RUGwzGDhdWY4j
                    cpHKMB8GA1UdIwQYMBaAFHm0WeZ7tuXkAXOACIjIGlj26ZtuMDIGCCsGAQUFBwEB
                    BCYwJDAiBggrBgEFBQcwAoYWaHR0cDovL3gxLmkubGVuY3Iub3JnLzATBgNVHSAE
                    DDAKMAgGBmeBDAECATAnBgNVHR8EIDAeMBygGqAYhhZodHRwOi8veDEuYy5sZW5j
                    ci5vcmcvMA0GCSqGSIb3DQEBCwUAA4ICAQBnE0hGINKsCYWi0Xx1ygxD5qihEjZ0
                    RI3tTZz1wuATH3ZwYPIp97kWEayanD1j0cDhIYzy4CkDo2jB8D5t0a6zZWzlr98d
                    AQFNh8uKJkIHdLShy+nUyeZxc5bNeMp1Lu0gSzE4McqfmNMvIpeiwWSYO9w82Ob8
                    otvXcO2JUYi3svHIWRm3+707DUbL51XMcY2iZdlCq4Wa9nbuk3WTU4gr6LY8MzVA
                    aDQG2+4U3eJ6qUF10bBnR1uuVyDYs9RhrwucRVnfuDj29CMLTsplM5f5wSV5hUpm
                    Uwp/vV7M4w4aGunt74koX71n4EdagCsL/Yk5+mAQU0+tue0JOfAV/R6t1k+Xk9s2
                    HMQFeoxppfzAVC04FdG9M+AC2JWxmFSt6BCuh3CEey3fE52Qrj9YM75rtvIjsm/1
                    Hl+u//Wqxnu1ZQ4jpa+VpuZiGOlWrqSP9eogdOhCGisnyewWJwRQOqK16wiGyZeR
                    xs/Bekw65vwSIaVkBruPiTfMOo0Zh4gVa8/qJgMbJbyrwwG97z/PRgmLKCDl8z3d
                    tA0Z7qq7fta0Gl24uyuB05dqI5J1LvAzKuWdIjT1tP8qCoxSE/xpix8hX2dt3h+/
                    jujUgFPFZ0EVZ0xSyBNRF3MboGZnYXFUxpNjTWPKpagDHJQmqrAcDmWJnMsFY3jS
                    u1igv3OefnWjSQ==
                    -----END CERTIFICATE-----
                """.trimIndent()
            ),
            X509Cert.fromPem(
                """
                    -----BEGIN CERTIFICATE-----
                    MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
                    TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
                    cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
                    WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
                    ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
                    MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
                    h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
                    0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
                    A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
                    T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
                    B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
                    B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
                    KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
                    OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
                    jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
                    qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
                    rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
                    HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
                    hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
                    ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
                    3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
                    NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
                    ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
                    TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
                    jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
                    oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
                    4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
                    mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
                    emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
                    -----END CERTIFICATE-----
                """.trimIndent()
            ))
        )
        multipazOrgCertChain.validate(Instant.parse("2026-03-09T00:00:00Z"))
    }

    @Test
    fun testToX5cAndFromX5c() = runTest {
        initKeys()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 1)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val intermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Intermediate"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = intermediateKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediateCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCert)
        }

        // 1. Single self-signed root certificate chain (size == 1)
        val singleRootChain = X509CertChain(listOf(rootCert))
        val singleRootX5cDefault = singleRootChain.toX5c() // excludeRoot = true by default
        assertEquals(1, (singleRootX5cDefault as JsonArray).size)
        assertEquals(singleRootChain, X509CertChain.fromX5c(singleRootX5cDefault))

        val singleRootX5cExplicit = singleRootChain.toX5c(excludeRoot = false)
        assertEquals(1, (singleRootX5cExplicit as JsonArray).size)
        assertEquals(singleRootChain, X509CertChain.fromX5c(singleRootX5cExplicit))

        // 2. Single non-self-signed certificate chain (size == 1)
        val singleLeafChain = X509CertChain(listOf(leafCert))
        val singleLeafX5c = singleLeafChain.toX5c(excludeRoot = true)
        assertEquals(1, (singleLeafX5c as JsonArray).size)
        assertEquals(singleLeafChain, X509CertChain.fromX5c(singleLeafX5c))

        // 3. Multi-certificate chain ending in a self-signed root (size == 3)
        val fullChain = X509CertChain(listOf(leafCert, intermediateCert, rootCert))
        val fullChainX5cExcluded = fullChain.toX5c(excludeRoot = true) as JsonArray
        assertEquals(2, fullChainX5cExcluded.size)
        assertEquals(
            X509CertChain(listOf(leafCert, intermediateCert)),
            X509CertChain.fromX5c(fullChainX5cExcluded)
        )

        val fullChainX5cIncluded = fullChain.toX5c(excludeRoot = false) as JsonArray
        assertEquals(3, fullChainX5cIncluded.size)
        assertEquals(fullChain, X509CertChain.fromX5c(fullChainX5cIncluded))

        // 4. Multi-certificate chain ending in a non-self-signed certificate (size == 2)
        val partialChain = X509CertChain(listOf(leafCert, intermediateCert))
        val partialChainX5c = partialChain.toX5c(excludeRoot = true) as JsonArray
        assertEquals(2, partialChainX5c.size)
        assertEquals(partialChain, X509CertChain.fromX5c(partialChainX5c))
    }

    @Test
    fun testToCoseX5Chain() = runTest {
        initKeys()
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 1)
            includeSubjectKeyIdentifier()
            includeAuthorityKeyIdentifierAsSubjectKeyIdentifier()
        }
        val intermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Intermediate"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = intermediateKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediateCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCert)
        }

        // 1. Single self-signed root certificate chain (size == 1)
        val singleRootChain = X509CertChain(listOf(rootCert))
        val singleRootCoseDefault = singleRootChain.toCoseX5Chain() // excludeRoot = true by default
        assertEquals(rootCert.toDataItem(), singleRootCoseDefault)
        assertEquals(singleRootChain, X509CertChain.fromDataItem(singleRootCoseDefault))

        val singleRootCoseExplicit = singleRootChain.toCoseX5Chain(excludeRoot = false)
        assertEquals(rootCert.toDataItem(), singleRootCoseExplicit)
        assertEquals(singleRootChain, X509CertChain.fromDataItem(singleRootCoseExplicit))

        // 2. Single non-self-signed certificate chain (size == 1)
        val singleLeafChain = X509CertChain(listOf(leafCert))
        val singleLeafCose = singleLeafChain.toCoseX5Chain(excludeRoot = true)
        assertEquals(leafCert.toDataItem(), singleLeafCose)
        assertEquals(singleLeafChain, X509CertChain.fromDataItem(singleLeafCose))

        // 3. Two-certificate chain ending in a self-signed root (size == 2) -> when root excluded, becomes single cert (Bstr)
        val twoCertChain = X509CertChain(listOf(leafCert, rootCert))
        val twoCertCoseExcluded = twoCertChain.toCoseX5Chain(excludeRoot = true)
        assertEquals(leafCert.toDataItem(), twoCertCoseExcluded)
        assertEquals(X509CertChain(listOf(leafCert)), X509CertChain.fromDataItem(twoCertCoseExcluded))

        val twoCertCoseIncluded = twoCertChain.toCoseX5Chain(excludeRoot = false)
        assertEquals(2, (twoCertCoseIncluded as org.multipaz.cbor.CborArray).items.size)
        assertEquals(twoCertChain, X509CertChain.fromDataItem(twoCertCoseIncluded))

        // 4. Multi-certificate chain ending in a self-signed root (size == 3) -> when root excluded, becomes array of 2
        val fullChain = X509CertChain(listOf(leafCert, intermediateCert, rootCert))
        val fullChainCoseExcluded = fullChain.toCoseX5Chain(excludeRoot = true)
        assertEquals(2, (fullChainCoseExcluded as org.multipaz.cbor.CborArray).items.size)
        assertEquals(
            X509CertChain(listOf(leafCert, intermediateCert)),
            X509CertChain.fromDataItem(fullChainCoseExcluded)
        )

        val fullChainCoseIncluded = fullChain.toCoseX5Chain(excludeRoot = false)
        assertEquals(3, (fullChainCoseIncluded as org.multipaz.cbor.CborArray).items.size)
        assertEquals(fullChain, X509CertChain.fromDataItem(fullChainCoseIncluded))

        // 5. Multi-certificate chain ending in a non-self-signed certificate (size == 2)
        val partialChain = X509CertChain(listOf(leafCert, intermediateCert))
        val partialChainCose = partialChain.toCoseX5Chain(excludeRoot = true)
        assertEquals(2, (partialChainCose as org.multipaz.cbor.CborArray).items.size)
        assertEquals(partialChain, X509CertChain.fromDataItem(partialChainCose))
    }

    @Test
    fun testValidateCaValidity() = runTest {
        initKeys()
        val now = Clock.System.now().truncateToWholeSeconds()

        // Root expired in the past
        val expiredRootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = now - 10.hours,
            validUntil = now - 5.hours,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
        }

        // Leaf is currently valid
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = expiredRootCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(expiredRootCert)
        }

        val chain = X509CertChain(listOf(leafCert, expiredRootCert))

        // When validateCaValidity = true (default), validation fails due to expired CA
        assertFailsWith<X509CertChainValidationException.Expired> {
            chain.validate(validateAt = now, validateCaValidity = true)
        }

        // When validateCaValidity = false, validation succeeds
        chain.validate(validateAt = now, validateCaValidity = false)
    }

    @Test
    fun testValidateValidityFalseBypassesLeafValidity() = runTest {
        initKeys()
        val now = Clock.System.now().truncateToWholeSeconds()

        // Leaf is expired
        val expiredLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = now - 10.hours,
            validUntil = now - 5.hours,
        ) {
            includeSubjectKeyIdentifier()
        }

        val validRootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
        }

        val chain = X509CertChain(listOf(expiredLeafCert, validRootCert))

        // When validateValidity = true, validation fails due to expired leaf
        assertFailsWith<X509CertChainValidationException.Expired> {
            chain.validate(validateAt = now, validateValidity = true)
        }

        // When validateValidity = false, validation succeeds
        chain.validate(validateAt = now, validateValidity = false)
    }

    @Test
    fun testValidateCaValidityFalseStillChecksLeafValidity() = runTest {
        initKeys()
        val now = Clock.System.now().truncateToWholeSeconds()

        // Leaf is expired
        val expiredLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = now - 10.hours,
            validUntil = now - 5.hours,
        ) {
            includeSubjectKeyIdentifier()
        }

        val validRootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            includeSubjectKeyIdentifier()
        }

        val chain = X509CertChain(listOf(expiredLeafCert, validRootCert))

        // Even when validateCaValidity = false, leaf expiration must still throw Expired
        assertFailsWith<X509CertChainValidationException.Expired> {
            chain.validate(validateAt = now, validateCaValidity = false)
        }
    }

    @Test
    fun testBasicConstraintsCaFalse() = runTest {
        initKeys()

        // EU reference PID issuer document signer certificate from
        // https://github.com/openwallet-foundation/multipaz/issues/2108
        // with BasicConstraints critical, CA:FALSE encoded as an empty SEQUENCE (30 00)
        // per DER rules for DEFAULT FALSE.
        val euPidDsCert = X509Cert.fromPem(
            """
            -----BEGIN CERTIFICATE-----
            MIIDbDCCAxKgAwIBAgIUe4Kzlw4Ssz8pooCGrSEpkjacV/EwCgYIKoZIzj0EAwIw
            VzEZMBcGA1UEAwwQUElEIElzc3VlciBDQSAwMjEtMCsGA1UECgwkRVVESSBXYWxs
            ZXQgUmVmZXJlbmNlIEltcGxlbWVudGF0aW9uMQswCQYDVQQGEwJMVTAeFw0yNjA5
            MjkxMjAxMjFaFw0yNzEyMjMxMjAxMjBaMHExGTAXBgNVBAMMEFBJRCBEUyAtIDAw
            MyBERVYxGDAWBgNVBGEMD0xFSUVVLTEyMzQ1Njc4OTEtMCsGA1UECgwkRVVESSBX
            YWxsZXQgUmVmZXJlbmNlIEltcGxlbWVudGF0aW9uMQswCQYDVQQGEwJMVTBZMBMG
            ByqGSM49AgEGCCqGSM49AwEHA0IABORnbm/HI77Uib1+xkP6lJ68zsrLv0G8DcTY
            AomX/wF48wOCIps9L6I2DuxE+8L5TQiloXIuOGP1A5wAqfbq33GjggGgMIIBnDAM
            BgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFFxi+9GmJnpnPzVXFDj4B1jgh7PwMFkG
            CCsGAQUFBwEBBE0wSzBJBggrBgEFBQcwAoY9aHR0cHM6Ly9wcmVwcm9kLnBraS5l
            dWRpdy5kZXYvYWlhL1BJRElzc3VlckNBMDItTFUuY2FjZXJ0LnBlbTAqBgNVHREE
            IzAhhh9odHRwczovL2VjLmRldi5pc3N1ZXIuZXVkaXcuZGV2MC4GA1UdIAQnMCUw
            IwYDKgMEMBwwGgYIKwYBBQUHAgEWDmV4YW1wbGUucG9saWN5MBsGA1UdJQQUMBIG
            ByiBjF0FAQIGByiBtTQEAQIwQwYDVR0fBDwwOjA4oDagNIYyaHR0cHM6Ly9wcmVw
            cm9kLnBraS5ldWRpdy5kZXYvY3JsL3BpZF9DQV9MVV8wMi5jcmwwHQYDVR0OBBYE
            FLoPAUp/N1j54IHVy0T9SpX+8Wk5MA4GA1UdDwEB/wQEAwIHgDAjBggrBgEFBQcB
            AwQXMBUwEwYGBACORgEGMAkGBwQAi+xOAQEwCgYIKoZIzj0EAwIDSAAwRQIhAIg5
            MqvG9q06gf782ys0IKPbPQNawEkIzV+0Z8JmwIl/AiAGCdqzEgH2pFxxsYJ+vEil
            J3QV72xOsSKnPdfWrMsqAQ==
            -----END CERTIFICATE-----
            """.trimIndent()
        )
        assertEquals(
            "3000",
            euPidDsCert.getExtensionValue(OID.X509_EXTENSION_BASIC_CONSTRAINTS.oid)?.toHex()
        )
        assertEquals(Pair(false, null), euPidDsCert.basicConstraints)

        // Verify Builder.setBasicConstraints(false, null) also encodes an empty SEQUENCE (30 00)
        // and round-trips to Pair(false, null).
        val builtCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setBasicConstraints(ca = false, pathLenConstraint = null)
        }
        assertEquals(
            "3000",
            builtCert.getExtensionValue(OID.X509_EXTENSION_BASIC_CONSTRAINTS.oid)?.toHex()
        )
        assertEquals(Pair(false, null), builtCert.basicConstraints)
    }

    @Test
    fun testRejectsEmptyChainAndMalformedEncodings() = runTest {
        initKeys()
        assertFailsWith<X509CertChainValidationException.MalformedCertificate> {
            X509CertChain(emptyList()).validate(validateAt = validFrom + 1.hours)
        }

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = null)
        }
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(2),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
        X509CertChain(listOf(leafCert, rootCert)).validate(validateAt = validFrom + 1.hours)

        val nonMinimalLeaf = X509Cert(ByteString(reencodeTbsWithNonMinimalLength(leafCert.encoded.toByteArray())))
        assertFailsWith<X509CertChainValidationException.MalformedCertificate> {
            X509CertChain(listOf(nonMinimalLeaf, rootCert)).validate(validateAt = validFrom + 1.hours)
        }

        // Re-sign leaf where TBS declares ES384 while outer signatureAlgorithm declares ES256.
        val outerSeq = ASN1.decode(leafCert.encoded.toByteArray()) as ASN1Sequence
        val tbsElements = (outerSeq.elements[0] as ASN1Sequence).elements.toMutableList()
        tbsElements[2] = ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.SIGNATURE_ECDSA_SHA384.oid)))
        val modifiedTbsSeq = ASN1Sequence(tbsElements)
        val encodedTbs = ASN1.encode(modifiedTbsSeq)
        val validEs256Sig = rootKey.sign(encodedTbs).toDerEncoded()
        val mismatchedAlgCert = X509Cert(
            ByteString(
                ASN1.encode(
                    ASN1Sequence(
                        listOf(
                            modifiedTbsSeq,
                            outerSeq.elements[1],
                            ASN1BitString(0, validEs256Sig.toByteArray()),
                        )
                    )
                )
            )
        )
        assertFailsWith<X509CertChainValidationException.MalformedCertificate> {
            X509CertChain(listOf(mismatchedAlgCert, rootCert)).validate(validateAt = validFrom + 1.hours)
        }
    }

    @Test
    fun testRejectsUnknownCriticalAndDuplicateExtensions() = runTest {
        initKeys()
        val unknownCriticalOid = "1.3.6.1.4.1.99999.1"
        val nameConstraintsOid = "2.5.29.30"
        val certPoliciesOid = "2.5.29.32"

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = null)
        }

        val leafWithUnknownCritical = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(2),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            addExtension(unknownCriticalOid, true, byteArrayOf(0x05, 0x00))
        }
        val exLeaf = assertFailsWith<X509CertChainValidationException.UnknownCriticalExtension> {
            X509CertChain(listOf(leafWithUnknownCritical, rootCert)).validate(validateAt = validFrom + 1.hours)
        }
        assertEquals(unknownCriticalOid, exLeaf.oid)
        // Single-cert chain validation must also enforce critical extension checks.
        assertFailsWith<X509CertChainValidationException.UnknownCriticalExtension> {
            X509CertChain(listOf(leafWithUnknownCritical)).validate(validateAt = validFrom + 1.hours)
        }
        // Explicitly opting into the OID succeeds once handled by caller.
        X509CertChain(listOf(leafWithUnknownCritical, rootCert)).validate(
            validateAt = validFrom + 1.hours,
            recognizedCriticalExtensions = X509CertChain.DEFAULT_RECOGNIZED_CRITICAL_EXTENSIONS + unknownCriticalOid,
        )

        val leafWithNonCritical = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(3),
            subject = X500Name.fromName("CN=Leaf NonCrit"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            addExtension(unknownCriticalOid, false, byteArrayOf(0x05, 0x00))
        }
        X509CertChain(listOf(leafWithNonCritical, rootCert)).validate(validateAt = validFrom + 1.hours)

        val caWithUnknownCritical = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(4),
            subject = X500Name.fromName("CN=Root Crit"),
            issuer = X500Name.fromName("CN=Root Crit"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = null)
            addExtension(unknownCriticalOid, true, byteArrayOf(0x05, 0x00))
        }
        val leafUnderCritCa = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(5),
            subject = X500Name.fromName("CN=Leaf Under Crit CA"),
            issuer = X500Name.fromName("CN=Root Crit"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
        assertFailsWith<X509CertChainValidationException.UnknownCriticalExtension> {
            X509CertChain(listOf(leafUnderCritCa, caWithUnknownCritical)).validate(validateAt = validFrom + 1.hours)
        }

        for (unsupportedCriticalOid in listOf(nameConstraintsOid, certPoliciesOid)) {
            val unsupportedLeaf = buildX509Cert(
                publicKey = leafKey.publicKey,
                signingKey = rootKey,
                serialNumber = ASN1Integer(6),
                subject = X500Name.fromName("CN=Leaf"),
                issuer = X500Name.fromName("CN=Root"),
                validFrom = validFrom,
                validUntil = validUntil,
            ) {
                setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
                addExtension(unsupportedCriticalOid, true, ASN1.encode(ASN1Sequence(emptyList())))
            }
            val ex = assertFailsWith<X509CertChainValidationException.UnknownCriticalExtension> {
                X509CertChain(listOf(unsupportedLeaf, rootCert)).validate(validateAt = validFrom + 1.hours)
            }
            assertEquals(unsupportedCriticalOid, ex.oid)
        }

        // All four standard critical extensions in DEFAULT_RECOGNIZED_CRITICAL_EXTENSIONS are accepted.
        val leafWithAllStandardCritical = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(7),
            subject = X500Name.fromName("CN=Leaf StandardCrit"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            setBasicConstraints(ca = false, pathLenConstraint = null)
            addExtension(
                OID.X509_EXTENSION_EXTENDED_KEY_USAGE.oid,
                true,
                ASN1.encode(ASN1Sequence(listOf(ASN1ObjectIdentifier("1.3.6.1.5.5.7.3.2"))))
            )
            addExtension(
                OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
                true,
                ASN1.encode(
                    ASN1Sequence(
                        listOf(
                            ASN1TaggedObject(
                                ASN1TagClass.CONTEXT_SPECIFIC,
                                ASN1Encoding.PRIMITIVE,
                                2,
                                "leaf.example.com".encodeToByteArray()
                            )
                        )
                    )
                )
            )
        }
        X509CertChain(listOf(leafWithAllStandardCritical, rootCert)).validate(validateAt = validFrom + 1.hours)

        // Duplicate extension OID (non-critical SKIP duplicated) must be rejected.
        val dupLeaf = resignCertWithDuplicateExtension(
            baseCert = leafWithNonCritical,
            signingKey = rootKey,
            duplicateOid = OID.X509_EXTENSION_SUBJECT_KEY_IDENTIFIER.oid
        )
        val dupEx = assertFailsWith<X509CertChainValidationException.DuplicateExtension> {
            X509CertChain(listOf(dupLeaf, rootCert)).validate(validateAt = validFrom + 1.hours)
        }
        assertEquals(OID.X509_EXTENSION_SUBJECT_KEY_IDENTIFIER.oid, dupEx.oid)
        assertFailsWith<X509CertChainValidationException.DuplicateExtension> {
            X509CertChain(listOf(dupLeaf)).validate(validateAt = validFrom + 1.hours)
        }
    }

    @Test
    fun testRejectsWrappedOidIntermediateCaEscalation() = runTest {
        initKeys()
        // Attack PoC: subscriber cert carries non-critical wrapped OIDs whose mod-2^32 values
        // used to collide with basicConstraints (2.5.29.19) and keyUsage (2.5.29.15).
        val wrappedBasicConstraintsOid = "2.5.29.4294967315"
        val wrappedKeyUsageOid = "2.5.29.4294967311"

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Root"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(ca = true, pathLenConstraint = null)
        }

        val wrappedOnlySub = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(2),
            subject = X500Name.fromName("CN=Subscriber As CA"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            addExtension(
                wrappedBasicConstraintsOid,
                false,
                ASN1.encode(ASN1Sequence(listOf(ASN1Boolean(true))))
            )
            addExtension(
                wrappedKeyUsageOid,
                false,
                ASN1.encode(X509KeyUsage.encodeSet(setOf(X509KeyUsage.KEY_CERT_SIGN)))
            )
        }
        val leafUnderWrappedOnly = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = intermediateKey,
            serialNumber = ASN1Integer(3),
            subject = X500Name.fromName("CN=Forged Leaf"),
            issuer = X500Name.fromName("CN=Subscriber As CA"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
        assertFailsWith<X509CertChainValidationException.KeyUsageMissing> {
            X509CertChain(listOf(leafUnderWrappedOnly, wrappedOnlySub, rootCert))
                .validate(validateAt = validFrom + 1.hours)
        }

        val realKeyUsageWrappedBcSub = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = rootKey,
            serialNumber = ASN1Integer(4),
            subject = X500Name.fromName("CN=Subscriber Wrapped BC"),
            issuer = X500Name.fromName("CN=Root"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            addExtension(
                wrappedBasicConstraintsOid,
                false,
                ASN1.encode(ASN1Sequence(listOf(ASN1Boolean(true))))
            )
        }
        val leafUnderWrappedBc = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = intermediateKey,
            serialNumber = ASN1Integer(5),
            subject = X500Name.fromName("CN=Forged Leaf 2"),
            issuer = X500Name.fromName("CN=Subscriber Wrapped BC"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
        assertFailsWith<X509CertChainValidationException.BasicConstraintsMissing> {
            X509CertChain(listOf(leafUnderWrappedBc, realKeyUsageWrappedBcSub, rootCert))
                .validate(validateAt = validFrom + 1.hours)
        }
    }
}

private suspend fun resignCertWithDuplicateExtension(
    baseCert: X509Cert,
    signingKey: AsymmetricKey,
    duplicateOid: String,
): X509Cert {
    val outerSeq = ASN1.decode(baseCert.encoded.toByteArray()) as ASN1Sequence
    val tbsSeq = outerSeq.elements[0] as ASN1Sequence
    val sigAlgSeq = outerSeq.elements[1] as ASN1Sequence
    val newTbsElements = tbsSeq.elements.map { elem ->
        if (elem is ASN1TaggedObject && elem.tag == 3) {
            val extSeq = ASN1.decode(elem.content) as ASN1Sequence
            val extra = ASN1Sequence(
                listOf(
                    ASN1ObjectIdentifier(duplicateOid),
                    ASN1OctetString(byteArrayOf(0x01, 0x02, 0x03, 0x04)),
                )
            )
            ASN1TaggedObject(
                elem.cls,
                elem.enc,
                elem.tag,
                ASN1.encode(ASN1Sequence(extSeq.elements + extra + extra))
            )
        } else {
            elem
        }
    }
    val newTbsSeq = ASN1Sequence(newTbsElements)
    val sigBytes = signingKey.sign(ASN1.encode(newTbsSeq)).toDerEncoded()
    return X509Cert(
        ByteString(ASN1.encode(ASN1Sequence(listOf(newTbsSeq, sigAlgSeq, ASN1BitString(0, sigBytes.toByteArray())))))
    )
}

private fun reencodeTbsWithNonMinimalLength(signedDer: ByteArray): ByteArray {
    val outerSeq = ASN1.decode(signedDer) as ASN1Sequence
    val tbsContent = ASN1.encode(outerSeq.elements[0] as ASN1Sequence)
    val sigAlgEncoded = ASN1.encode(outerSeq.elements[1])
    val sigBitStringEncoded = ASN1.encode(outerSeq.elements[2])
    val tbsHeaderLen = when {
        (tbsContent[1].toInt() and 0x80) == 0 -> 2
        else -> 2 + (tbsContent[1].toInt() and 0x7f)
    }
    val tbsValue = tbsContent.copyOfRange(tbsHeaderLen, tbsContent.size)
    val patchedTbs = byteArrayOf(
        0x30.toByte(),
        0x83.toByte(),
        0x00,
        ((tbsValue.size ushr 8) and 0xff).toByte(),
        (tbsValue.size and 0xff).toByte(),
    ) + tbsValue
    val outerValue = patchedTbs + sigAlgEncoded + sigBitStringEncoded
    val outerLen = outerValue.size
    val outerHeader = if (outerLen < 0x80) {
        byteArrayOf(0x30, outerLen.toByte())
    } else if (outerLen <= 0xff) {
        byteArrayOf(0x30, 0x81.toByte(), outerLen.toByte())
    } else {
        byteArrayOf(0x30, 0x82.toByte(), (outerLen ushr 8).toByte(), outerLen.toByte())
    }
    return outerHeader + outerValue
}