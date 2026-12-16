package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1Set
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.fromHex
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class Pkcs12Tests {

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    // -------------------------------------------------------------------------
    // PBKDF2 RFC 6070 Test Vectors
    // -------------------------------------------------------------------------

    @Test
    fun testPbkdf2Rfc6070Test1() = runTest {
        val dk = Pbkdf2.deriveKey(
            prfAlgorithm = Algorithm.HMAC_INSECURE_SHA1,
            password = "password".encodeToByteArray(),
            salt = "salt".encodeToByteArray(),
            iterationCount = 1,
            keyLength = 20
        )
        try {
            assertContentEquals("0c60c80f961f0e71f3a9b524af6012062fe037a6".fromHex().toByteArray(), dk)
        } finally {
            dk.secureZero()
        }
    }

    @Test
    fun testPbkdf2Rfc6070Test2() = runTest {
        val dk = Pbkdf2.deriveKey(
            prfAlgorithm = Algorithm.HMAC_INSECURE_SHA1,
            password = "password".encodeToByteArray(),
            salt = "salt".encodeToByteArray(),
            iterationCount = 2,
            keyLength = 20
        )
        try {
            assertContentEquals("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957".fromHex().toByteArray(), dk)
        } finally {
            dk.secureZero()
        }
    }

    @Test
    fun testPbkdf2Rfc6070Test3() = runTest {
        val dk = Pbkdf2.deriveKey(
            prfAlgorithm = Algorithm.HMAC_INSECURE_SHA1,
            password = "password".encodeToByteArray(),
            salt = "salt".encodeToByteArray(),
            iterationCount = 4096,
            keyLength = 20
        )
        try {
            assertContentEquals("4b007901b765489abead49d926f721d065a429c1".fromHex().toByteArray(), dk)
        } finally {
            dk.secureZero()
        }
    }

    @Test
    fun testPbkdf2HmacSha256() = runTest {
        val dk = Pbkdf2.deriveKey(
            prfAlgorithm = Algorithm.HMAC_SHA256,
            password = "password".encodeToByteArray(),
            salt = "salt".encodeToByteArray(),
            iterationCount = 4096,
            keyLength = 32
        )
        try {
            assertContentEquals("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a".fromHex().toByteArray(), dk)
        } finally {
            dk.secureZero()
        }
    }

    // -------------------------------------------------------------------------
    // AES-CBC & PKCS#7 Padding
    // -------------------------------------------------------------------------

    @Test
    fun testAesCbcNistVectors() = runTest {
        // NIST SP 800-38A F.2.1 AES-128-CBC
        val iv = "000102030405060708090a0b0c0d0e0f".fromHex()
        val pt = "6bc1bee22e409f96e93d7e117393172a".fromHex()

        val key128Bytes = "2b7e151628aed2a6abf7158809cf4f3c".fromHex().toByteArray()
        try {
            SecretKey(key128Bytes).use { key128 ->
                val ct = Crypto.encrypt(Algorithm.A128CBC, key128, iv, pt)
                val decrypted = Crypto.decrypt(Algorithm.A128CBC, key128, iv, ct)
                assertEquals(pt, decrypted)
            }
        } finally {
            key128Bytes.secureZero()
        }

        // AES-256-CBC
        val key256Bytes = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4".fromHex().toByteArray()
        try {
            SecretKey(key256Bytes).use { key256 ->
                val ct256 = Crypto.encrypt(Algorithm.A256CBC, key256, iv, pt)
                val decrypted256 = Crypto.decrypt(Algorithm.A256CBC, key256, iv, ct256)
                assertEquals(pt, decrypted256)
            }
        } finally {
            key256Bytes.secureZero()
        }
    }

    @Test
    fun testAesCbcInvalidPaddingThrows() = runTest {
        val keyBytes = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".fromHex().toByteArray()
        try {
            SecretKey(keyBytes).use { key ->
                val iv = "000102030405060708090a0b0c0d0e0f".fromHex()
                val corruptedCt = ByteString(ByteArray(32) { 0x42 })

                assertFailsWith<IllegalStateException> {
                    Crypto.decrypt(Algorithm.A256CBC, key, iv, corruptedCt)
                }
            }
        } finally {
            keyBytes.secureZero()
        }
    }

    @Test
    fun testAesCbcAlgorithmIdentifiers() {
        assertEquals(-65531, Algorithm.A128CBC.coseAlgorithmIdentifier)
        assertEquals(-65530, Algorithm.A192CBC.coseAlgorithmIdentifier)
        assertEquals(-65529, Algorithm.A256CBC.coseAlgorithmIdentifier)

        assertEquals("A128CBC", Algorithm.A128CBC.joseAlgorithmIdentifier)
        assertEquals("A192CBC", Algorithm.A192CBC.joseAlgorithmIdentifier)
        assertEquals("A256CBC", Algorithm.A256CBC.joseAlgorithmIdentifier)

        assertEquals(Algorithm.A128CBC, Algorithm.fromCoseAlgorithmIdentifier(-65531))
        assertEquals(Algorithm.A192CBC, Algorithm.fromCoseAlgorithmIdentifier(-65530))
        assertEquals(Algorithm.A256CBC, Algorithm.fromCoseAlgorithmIdentifier(-65529))

        assertEquals(Algorithm.A128CBC, Algorithm.fromJoseAlgorithmIdentifier("A128CBC"))
        assertEquals(Algorithm.A192CBC, Algorithm.fromJoseAlgorithmIdentifier("A192CBC"))
        assertEquals(Algorithm.A256CBC, Algorithm.fromJoseAlgorithmIdentifier("A256CBC"))
    }

    // -------------------------------------------------------------------------
    // OpenSSL Test Vectors Decoding
    // -------------------------------------------------------------------------

    @Test
    fun testDecodeBobBobson() = runTest {
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.bobBobsonBytes, "xyz123")
        val privKey = p12.privateKey as EcPrivateKey
        assertEquals(EcCurve.P256, privKey.curve)
        assertEquals(2, p12.certChain.certificates.size)

        val leaf = p12.certChain.certificates[0]
        assertEquals("CN=Bob Bobson,O=Utopia Brewery,C=ZZ", leaf.subject.name)
        assertEquals("CN=Utopia Brewery Reader CA,O=Utopia Brewery,C=ZZ", leaf.issuer.name)
        assertEquals(privKey.publicKey, leaf.ecPublicKey)

        val ca = p12.certChain.certificates[1]
        assertEquals("CN=Utopia Brewery Reader CA,O=Utopia Brewery,C=ZZ", ca.subject.name)
    }

    @Test
    fun testDecodeBobBobsonWrongPassphraseThrows() = runTest {
        assertFailsWith<Pkcs12WrongPassphraseException> {
            Pkcs12.fromDer(Pkcs12TestVectors.bobBobsonBytes, "wrong_pass")
        }
    }

    @Test
    fun testDecodeP384Chain() = runTest {
        if (!Crypto.supportedCurves.contains(EcCurve.P384)) return@runTest
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.p384ChainBytes, "secret384")
        val privKey = p12.privateKey as EcPrivateKey
        assertEquals(EcCurve.P384, privKey.curve)
        assertEquals(2, p12.certChain.certificates.size)
        assertEquals("O=Multipaz Test,CN=P384 Leaf", p12.certChain.certificates[0].subject.name)
        assertEquals("O=Multipaz Test,CN=P384 Root CA", p12.certChain.certificates[1].subject.name)
        assertEquals(privKey.publicKey, p12.certChain.certificates[0].ecPublicKey)
    }

    @Test
    fun testDecodeP521Chain() = runTest {
        if (!Crypto.supportedCurves.contains(EcCurve.P521)) return@runTest
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.p521ChainBytes, "secret521")
        val privKey = p12.privateKey as EcPrivateKey
        assertEquals(EcCurve.P521, privKey.curve)
        assertEquals(3, p12.certChain.certificates.size)
        assertEquals("CN=P521 Leaf", p12.certChain.certificates[0].subject.name)
        assertEquals("CN=P521 Intermediate CA", p12.certChain.certificates[1].subject.name)
        assertEquals("CN=P521 Root CA", p12.certChain.certificates[2].subject.name)
        assertEquals(privKey.publicKey, p12.certChain.certificates[0].ecPublicKey)
    }

    @Test
    fun testDecodeEd25519() = runTest {
        if (!Crypto.supportedCurves.contains(EcCurve.ED25519)) return@runTest
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.ed25519Bytes, "ed25519_pass")
        val privKey = p12.privateKey as EcPrivateKey
        assertEquals(EcCurve.ED25519, privKey.curve)
        assertEquals(1, p12.certChain.certificates.size)
        assertEquals("CN=Ed25519 Test", p12.certChain.certificates[0].subject.name)
        assertEquals(privKey.publicKey, p12.certChain.certificates[0].ecPublicKey)
    }

    @Test
    fun testDecodeEd448() = runTest {
        if (!Crypto.supportedCurves.contains(EcCurve.ED448)) return@runTest
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.ed448Bytes, "ed448_pass")
        val privKey = p12.privateKey as EcPrivateKey
        assertEquals(EcCurve.ED448, privKey.curve)
        assertEquals(1, p12.certChain.certificates.size)
        assertEquals("CN=Ed448 Test", p12.certChain.certificates[0].subject.name)
        assertEquals(privKey.publicKey, p12.certChain.certificates[0].ecPublicKey)
    }

    @Test
    fun testDecodeBrainpoolP256() = runTest {
        if (!Crypto.supportedCurves.contains(EcCurve.BRAINPOOLP256R1)) return@runTest
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.brainpoolP256Bytes, "brainpool_pass")
        val privKey = p12.privateKey as EcPrivateKey
        assertEquals(EcCurve.BRAINPOOLP256R1, privKey.curve)
        assertEquals(1, p12.certChain.certificates.size)
        assertEquals("CN=Brainpool P256 Test", p12.certChain.certificates[0].subject.name)
        assertEquals(privKey.publicKey, p12.certChain.certificates[0].ecPublicKey)
    }

    @Test
    fun testDecodeEmptyPassphrase() = runTest {
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.emptyPassphraseBytes, "")
        assertEquals(EcCurve.P256, (p12.privateKey as EcPrivateKey).curve)
        assertEquals(1, p12.certChain.certificates.size)
        assertEquals("CN=Empty Pass Test", p12.certChain.certificates[0].subject.name)
    }

    @Test
    fun testDecodeNullPassphrase() = runTest {
        val p12Empty = Pkcs12.fromDer(Pkcs12TestVectors.emptyPassphraseBytes, null)
        assertEquals(EcCurve.P256, (p12Empty.privateKey as EcPrivateKey).curve)
        assertEquals("CN=Empty Pass Test", p12Empty.certChain.certificates[0].subject.name)

        val p12Plain = Pkcs12.fromDer(Pkcs12TestVectors.unencryptedPlainBytes, null)
        assertEquals(EcCurve.P256, (p12Plain.privateKey as EcPrivateKey).curve)
        assertEquals("CN=Plain Test", p12Plain.certChain.certificates[0].subject.name)
    }

    @Test
    fun testDecodeProtectedWithNullPassphraseThrows() = runTest {
        assertFailsWith<Pkcs12WrongPassphraseException> {
            Pkcs12.fromDer(Pkcs12TestVectors.bobBobsonBytes, null)
        }
    }

    @Test
    fun testDecodeAes128Pbes2() = runTest {
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.aes128Pbes2Bytes, "pass128")
        assertEquals(EcCurve.P256, (p12.privateKey as EcPrivateKey).curve)
        assertEquals(1, p12.certChain.certificates.size)
        assertEquals("CN=AES128 Test", p12.certChain.certificates[0].subject.name)
    }

    @Test
    fun testDecodeUnencryptedPlain() = runTest {
        val p12 = Pkcs12.fromDer(Pkcs12TestVectors.unencryptedPlainBytes, null)
        assertEquals(EcCurve.P256, (p12.privateKey as EcPrivateKey).curve)
        assertEquals(1, p12.certChain.certificates.size)
        assertEquals("CN=Plain Test", p12.certChain.certificates[0].subject.name)
    }

    @Test
    fun testDecodeInvalidDataThrows() = runTest {
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer("not a valid p12".encodeToByteString(), "pass")
        }
    }

    // -------------------------------------------------------------------------
    // Generation & Round-Trip Tests
    // -------------------------------------------------------------------------

    private fun testRoundTripWithCurve(curve: EcCurve, passphrase: String?) = runTest {
        if (!Crypto.supportedCurves.contains(curve)) return@runTest

        val key = Crypto.createEcPrivateKey(curve)
        val now = Clock.System.now()
        val cert = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, curve.defaultSigningAlgorithmFullySpecified),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test Roundtrip,O=Multipaz"),
            issuer = X500Name.fromName("CN=Test Roundtrip,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}

        val originalP12 = Pkcs12(key, X509CertChain(listOf(cert)))
        val encodedDer = originalP12.toDer(passphrase)

        val decodedP12 = Pkcs12.fromDer(encodedDer, passphrase)
        val decodedKey = decodedP12.privateKey as EcPrivateKey
        assertEquals(originalP12.privateKey.let { (it as EcPrivateKey).curve }, decodedKey.curve)
        assertContentEquals((originalP12.privateKey as EcPrivateKey).d, decodedKey.d)
        assertEquals(originalP12.certChain.certificates.size, decodedP12.certChain.certificates.size)
        assertEquals(originalP12.certChain.certificates[0].subject, decodedP12.certChain.certificates[0].subject)
        assertEquals(originalP12.certChain.certificates[0].encoded, decodedP12.certChain.certificates[0].encoded)

        // Verify that the decoded key can sign and the decoded cert verifies it
        if (curve.defaultSigningAlgorithmFullySpecified.isSigning) {
            val message = "Hello PKCS#12".encodeToByteString()
            val signature = Crypto.sign(decodedKey, curve.defaultSigningAlgorithmFullySpecified, message)
            Crypto.checkSignature(
                publicKey = decodedP12.certChain.certificates[0].ecPublicKey,
                message = message,
                algorithm = curve.defaultSigningAlgorithmFullySpecified,
                signature = signature
            )
        }

        // Verify wrong passphrase on encoded DER fails
        assertFailsWith<Pkcs12WrongPassphraseException> {
            Pkcs12.fromDer(encodedDer, (passphrase ?: "") + "_wrong")
        }
    }

    @Test fun testRoundTripP256() = testRoundTripWithCurve(EcCurve.P256, "p256_passphrase")
    @Test fun testRoundTripP384() = testRoundTripWithCurve(EcCurve.P384, "p384_passphrase")
    @Test fun testRoundTripP521() = testRoundTripWithCurve(EcCurve.P521, "p521_passphrase")
    @Test fun testRoundTripEd25519() = testRoundTripWithCurve(EcCurve.ED25519, "ed25519_passphrase")
    @Test fun testRoundTripEd448() = testRoundTripWithCurve(EcCurve.ED448, "ed448_passphrase")
    @Test fun testRoundTripBrainpoolP256() = testRoundTripWithCurve(EcCurve.BRAINPOOLP256R1, "bp_passphrase")
    @Test fun testRoundTripEmptyPassphrase() = testRoundTripWithCurve(EcCurve.P256, "")
    @Test fun testRoundTripNullPassphrase() = testRoundTripWithCurve(EcCurve.P256, null)

    @Test
    fun testMultiCertChainRoundTrip() = runTest {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, EcCurve.P256.defaultSigningAlgorithmFullySpecified),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA,O=Multipaz"),
            issuer = X500Name.fromName("CN=Root CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(true, 1)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, EcCurve.P256.defaultSigningAlgorithmFullySpecified),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Leaf Client,O=Multipaz"),
            issuer = X500Name.fromName("CN=Root CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        val originalP12 = Pkcs12(leafKey, X509CertChain(listOf(leafCert, rootCert)))
        val encodedDer = originalP12.toDer("chain_pass")

        val decodedP12 = Pkcs12.fromDer(encodedDer, "chain_pass")
        assertEquals(2, decodedP12.certChain.certificates.size)
        assertEquals("CN=Leaf Client,O=Multipaz", decodedP12.certChain.certificates[0].subject.name)
        assertEquals("CN=Root CA,O=Multipaz", decodedP12.certChain.certificates[1].subject.name)
        assertContentEquals(leafKey.d, (decodedP12.privateKey as EcPrivateKey).d)
    }

    @Test
    fun testRoundTripMlDsa65() = runTest {
        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms) return@runTest
        val rootKey = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val leafKey = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val now = Clock.System.now()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, Algorithm.ML_DSA_65),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=PQ Root CA,O=Multipaz"),
            issuer = X500Name.fromName("CN=PQ Root CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(true, 0)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, Algorithm.ML_DSA_65),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=PQ Reader Leaf,O=Multipaz"),
            issuer = X500Name.fromName("CN=PQ Root CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        for (passphrase in listOf("pq_passphrase", null)) {
            val original = Pkcs12(leafKey, X509CertChain(listOf(leafCert, rootCert)))
            val der = original.toDer(passphrase)
            val decoded = Pkcs12.fromDer(der, passphrase)
            val decodedKey = decoded.privateKey as MlDsaPrivateKey
            assertEquals(Algorithm.ML_DSA_65, decodedKey.algorithm)
            assertEquals(leafKey.publicKey, decodedKey.publicKey)
            assertEquals(2, decoded.certChain.certificates.size)

            val msg = "Hello PQ PKCS#12".encodeToByteString()
            val sig = Crypto.sign(decodedKey, Algorithm.ML_DSA_65, msg)
            Crypto.checkSignature(
                decoded.certChain.certificates[0].publicKey as MlDsaPublicKey,
                msg,
                Algorithm.ML_DSA_65,
                sig
            )

            assertFailsWith<Pkcs12WrongPassphraseException> {
                Pkcs12.fromDer(der, (passphrase ?: "") + "_wrong")
            }
        }
    }

    @Test
    fun testRoundTripHybridPqt() = runTest {
        if (Algorithm.ML_DSA_65_ES384 !in Crypto.supportedHybridSigningAlgorithms) return@runTest
        val rootKey = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        val leafKey = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        val now = Clock.System.now()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, Algorithm.ML_DSA_65_ES384),
            serialNumber = ASN1Integer(10L),
            subject = X500Name.fromName("CN=PQT Root CA,O=Multipaz"),
            issuer = X500Name.fromName("CN=PQT Root CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(true, 0)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, Algorithm.ML_DSA_65_ES384),
            serialNumber = ASN1Integer(11L),
            subject = X500Name.fromName("CN=PQT Reader Leaf,O=Multipaz"),
            issuer = X500Name.fromName("CN=PQT Root CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
        }

        for (passphrase in listOf("pqt_passphrase", null)) {
            val original = Pkcs12(leafKey, X509CertChain(listOf(leafCert, rootCert)))
            val der = original.toDer(passphrase)
            val decoded = Pkcs12.fromDer(der, passphrase)
            val decodedKey = decoded.privateKey as HybridPrivateKey
            assertEquals(Algorithm.ML_DSA_65_ES384, decodedKey.algorithm)
            assertEquals(leafKey.publicKey, decodedKey.publicKey)
            assertEquals(2, decoded.certChain.certificates.size)

            val msg = "Hello PQT PKCS#12".encodeToByteString()
            val sig = Crypto.sign(decodedKey, Algorithm.ML_DSA_65_ES384, msg)
            Crypto.checkSignature(
                decoded.certChain.certificates[0].publicKey as HybridPublicKey,
                msg,
                Algorithm.ML_DSA_65_ES384,
                sig
            )

            assertFailsWith<Pkcs12WrongPassphraseException> {
                Pkcs12.fromDer(der, (passphrase ?: "") + "_wrong")
            }
        }
    }

    @Test
    fun testRoundTripRsa2048() = runTest {
        val key = Crypto.createRsaPrivateKey(2048)
        val now = Clock.System.now()
        val cert = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, Algorithm.RS256),
            serialNumber = ASN1Integer(20L),
            subject = X500Name.fromName("CN=RSA Test,O=Multipaz"),
            issuer = X500Name.fromName("CN=RSA Test,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}

        val original = Pkcs12(key, X509CertChain(listOf(cert)))
        val der = original.toDer("rsa_pass")
        val decoded = Pkcs12.fromDer(der, "rsa_pass")
        val decodedKey = decoded.privateKey as RsaPrivateKey
        assertEquals(key.publicKey, decodedKey.publicKey)

        val msg = "Hello RSA PKCS#12".encodeToByteString()
        val sig = Crypto.sign(decodedKey, Algorithm.RS256, msg)
        Crypto.checkSignature(
            decoded.certChain.certificates[0].publicKey as RsaPublicKey,
            msg,
            Algorithm.RS256,
            sig
        )

        assertFailsWith<Pkcs12WrongPassphraseException> {
            Pkcs12.fromDer(der, "wrong_rsa_pass")
        }
    }

    @Test
    fun testMismatchedCertificateRejected() = runTest {
        val key1 = Crypto.createEcPrivateKey(EcCurve.P384)
        val key2 = Crypto.createEcPrivateKey(EcCurve.P384)
        val now = Clock.System.now()
        val cert2 = buildX509Cert(
            publicKey = key2.publicKey,
            signingKey = AsymmetricKey.anonymous(key2, Algorithm.ESP384),
            serialNumber = ASN1Integer(30L),
            subject = X500Name.fromName("CN=Other Key,O=Multipaz"),
            issuer = X500Name.fromName("CN=Other Key,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}

        assertFailsWith<IllegalArgumentException> {
            Pkcs12(key1, X509CertChain(listOf(cert2)))
        }
    }

    private fun buildUnencryptedPkcs12(
        privateKeyInfoDer: ByteString,
        certs: List<X509Cert>,
        keyLocalId: ByteString? = null,
        certLocalIds: List<ByteString?> = List(certs.size) { null },
    ): ByteString {
        fun localIdAttr(id: ByteString): ASN1Sequence = ASN1Sequence(listOf(
            ASN1ObjectIdentifier(OID.PKCS12_LOCAL_KEY_ID.oid),
            ASN1Set(listOf(ASN1OctetString(id)))
        ))

        val keyBagElements = mutableListOf(
            ASN1ObjectIdentifier(OID.PKCS12_KEY_BAG.oid),
            ASN1TaggedObject(ASN1TagClass.CONTEXT_SPECIFIC, ASN1Encoding.CONSTRUCTED, 0, privateKeyInfoDer),
        )
        if (keyLocalId != null) {
            keyBagElements.add(ASN1Set(listOf(localIdAttr(keyLocalId))))
        }
        val keySafeContents = ASN1Sequence(listOf(ASN1Sequence(keyBagElements)))
        val keyContentInfo = ASN1Sequence(listOf(
            ASN1ObjectIdentifier(OID.PKCS7_DATA.oid),
            ASN1TaggedObject(
                ASN1TagClass.CONTEXT_SPECIFIC,
                ASN1Encoding.CONSTRUCTED,
                0,
                ASN1.encode(ASN1OctetString(ASN1.encode(keySafeContents)))
            )
        ))

        val certBags = certs.mapIndexed { idx, cert ->
            val certBagValue = ASN1Sequence(listOf(
                ASN1ObjectIdentifier(OID.PKCS12_X509_CERTIFICATE.oid),
                ASN1TaggedObject(
                    ASN1TagClass.CONTEXT_SPECIFIC,
                    ASN1Encoding.CONSTRUCTED,
                    0,
                    ASN1.encode(ASN1OctetString(cert.encoded))
                )
            ))
            val bagElements = mutableListOf(
                ASN1ObjectIdentifier(OID.PKCS12_CERT_BAG.oid),
                ASN1TaggedObject(ASN1TagClass.CONTEXT_SPECIFIC, ASN1Encoding.CONSTRUCTED, 0, ASN1.encode(certBagValue)),
            )
            certLocalIds.getOrNull(idx)?.let { id ->
                bagElements.add(ASN1Set(listOf(localIdAttr(id))))
            }
            ASN1Sequence(bagElements)
        }
        val certsSafeContents = ASN1Sequence(certBags)
        val certsContentInfo = ASN1Sequence(listOf(
            ASN1ObjectIdentifier(OID.PKCS7_DATA.oid),
            ASN1TaggedObject(
                ASN1TagClass.CONTEXT_SPECIFIC,
                ASN1Encoding.CONSTRUCTED,
                0,
                ASN1.encode(ASN1OctetString(ASN1.encode(certsSafeContents)))
            )
        ))

        val authSafe = ASN1Sequence(listOf(certsContentInfo, keyContentInfo))
        val authSafeContentInfo = ASN1Sequence(listOf(
            ASN1ObjectIdentifier(OID.PKCS7_DATA.oid),
            ASN1TaggedObject(
                ASN1TagClass.CONTEXT_SPECIFIC,
                ASN1Encoding.CONSTRUCTED,
                0,
                ASN1.encode(ASN1OctetString(ASN1.encode(authSafe)))
            )
        ))
        return ASN1.encode(ASN1Sequence(listOf(ASN1Integer(3L), authSafeContentInfo)))
    }

    @Test
    fun testRoundTripAndMismatchedX25519() = runTest {
        if (EcCurve.X25519 !in Crypto.supportedCurves) return@runTest

        val caKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val x1 = Crypto.createEcPrivateKey(EcCurve.X25519)
        val x2 = Crypto.createEcPrivateKey(EcCurve.X25519)
        val now = Clock.System.now()

        val caCert = buildX509Cert(
            publicKey = caKey.publicKey,
            signingKey = AsymmetricKey.anonymous(caKey, Algorithm.ESP256),
            serialNumber = ASN1Integer(40L),
            subject = X500Name.fromName("CN=X25519 Test CA,O=Multipaz"),
            issuer = X500Name.fromName("CN=X25519 Test CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(true, 0)
        }

        val leafCert = buildX509Cert(
            publicKey = x1.publicKey,
            signingKey = AsymmetricKey.anonymous(caKey, Algorithm.ESP256),
            serialNumber = ASN1Integer(41L),
            subject = X500Name.fromName("CN=X25519 Leaf,O=Multipaz"),
            issuer = X500Name.fromName("CN=X25519 Test CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(caCert)
        }

        val der = Pkcs12(x1, X509CertChain(listOf(leafCert, caCert))).toDer("x25519_pass")
        val decoded = Pkcs12.fromDer(der, "x25519_pass")
        val decodedKey = decoded.privateKey as EcPrivateKey
        assertEquals(EcCurve.X25519, decodedKey.curve)
        assertContentEquals(x1.d, decodedKey.d)
        assertEquals(2, decoded.certChain.certificates.size)

        Crypto.createEcPrivateKey(EcCurve.X25519).use { peer ->
            Crypto.keyAgreement(decodedKey, peer.publicKey).use { ss1 ->
                Crypto.keyAgreement(peer, leafCert.ecPublicKey).use { ss2 ->
                    assertEquals(ss1, ss2)
                }
            }
        }

        val x2Pkcs8 = ASN1.encode(
            ASN1Sequence(listOf(
                ASN1Integer(0L),
                ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.X25519.oid))),
                ASN1OctetString(ASN1.encode(ASN1OctetString(ByteString(x2.d)))),
            ))
        )
        val localId = ByteString(1, 2, 3, 4)
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(x2Pkcs8, listOf(leafCert), keyLocalId = localId, certLocalIds = listOf(localId)), null)
        }
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(x2Pkcs8, listOf(leafCert, caCert)), null)
        }
    }

    @Test
    fun testRoundTripAndMismatchedMlKem768() = runTest {
        if (Algorithm.ML_KEM_768 !in Crypto.supportedMlKemAlgorithms) return@runTest

        val caKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val kem1 = Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_768)
        val kem2 = Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_768)
        val now = Clock.System.now()

        val caCert = buildX509Cert(
            publicKey = caKey.publicKey,
            signingKey = AsymmetricKey.anonymous(caKey, Algorithm.ESP256),
            serialNumber = ASN1Integer(50L),
            subject = X500Name.fromName("CN=ML-KEM Test CA,O=Multipaz"),
            issuer = X500Name.fromName("CN=ML-KEM Test CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(true, 0)
        }

        val leafCert = buildX509Cert(
            publicKey = kem1.publicKey,
            signingKey = AsymmetricKey.anonymous(caKey, Algorithm.ESP256),
            serialNumber = ASN1Integer(51L),
            subject = X500Name.fromName("CN=ML-KEM Leaf,O=Multipaz"),
            issuer = X500Name.fromName("CN=ML-KEM Test CA,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(caCert)
        }

        val der = Pkcs12(kem1, X509CertChain(listOf(leafCert, caCert))).toDer("mlkem_pass")
        val decoded = Pkcs12.fromDer(der, "mlkem_pass")
        val decodedKey = decoded.privateKey as MlKemPrivateKey
        assertEquals(Algorithm.ML_KEM_768, decodedKey.algorithm)
        assertEquals(kem1.publicKey, decodedKey.publicKey)

        Crypto.kemEncapsulate(leafCert.publicKey as MlKemPublicKey).use { encap ->
            Crypto.kemDecapsulate(decodedKey, encap.ciphertext).use { decap ->
                assertEquals(encap.sharedSecret, decap)
            }
        }

        assertFailsWith<Pkcs12WrongPassphraseException> {
            Pkcs12.fromDer(der, "wrong_mlkem_pass")
        }

        val kem2Pkcs8 = ByteString(kem2.toPkcs8())
        val localId = ByteString(5, 6, 7, 8)
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(kem2Pkcs8, listOf(leafCert), keyLocalId = localId, certLocalIds = listOf(localId)), null)
        }
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(kem2Pkcs8, listOf(leafCert, caCert)), null)
        }
    }

    @Test
    fun testMismatchedRsaPrivateComponentsRejected() = runTest {
        val rsa1 = Crypto.createRsaPrivateKey(2048)
        val rsa2 = Crypto.createRsaPrivateKey(2048)
        val now = Clock.System.now()
        val cert1 = buildX509Cert(
            publicKey = rsa1.publicKey,
            signingKey = AsymmetricKey.anonymous(rsa1, Algorithm.RS256),
            serialNumber = ASN1Integer(60L),
            subject = X500Name.fromName("CN=RSA 1,O=Multipaz"),
            issuer = X500Name.fromName("CN=RSA 1,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}

        val pki1 = ASN1.decode(ByteString(rsa1.toPrivateKeyInfo())) as ASN1Sequence
        val rsaSeq1 = ASN1.decode((pki1.elements[2] as ASN1OctetString).value) as ASN1Sequence
        val pki2 = ASN1.decode(ByteString(rsa2.toPrivateKeyInfo())) as ASN1Sequence
        val rsaSeq2 = ASN1.decode((pki2.elements[2] as ASN1OctetString).value) as ASN1Sequence

        // Forge an RSAPrivateKey keeping rsa1's (n, e) so publicKey matches cert1, but swapping rsa2's (d, p, q, ...).
        val forgedRsaSeq = ASN1Sequence(
            listOf(rsaSeq1.elements[0], rsaSeq1.elements[1], rsaSeq1.elements[2]) +
                rsaSeq2.elements.drop(3)
        )
        val forgedPki = ASN1.encode(
            ASN1Sequence(listOf(pki1.elements[0], pki1.elements[1], ASN1OctetString(ASN1.encode(forgedRsaSeq))))
        )

        val localId = ByteString(9, 10, 11, 12)
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(forgedPki, listOf(cert1), keyLocalId = localId, certLocalIds = listOf(localId)), null)
        }
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(forgedPki, listOf(cert1)), null)
        }
    }

    @Test
    fun testMismatchedEcWithoutEmbeddedPublicKeyRejected() = runTest {
        val ec1 = Crypto.createEcPrivateKey(EcCurve.P256)
        val ec2 = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val cert1 = buildX509Cert(
            publicKey = ec1.publicKey,
            signingKey = AsymmetricKey.anonymous(ec1, Algorithm.ESP256),
            serialNumber = ASN1Integer(70L),
            subject = X500Name.fromName("CN=EC 1,O=Multipaz"),
            issuer = X500Name.fromName("CN=EC 1,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}

        // Build EC PrivateKeyInfo for ec2 WITHOUT [1] publicKey so decoder injects cert1.publicKey.
        val ec2WithoutPubPkcs8 = ASN1.encode(
            ASN1Sequence(listOf(
                ASN1Integer(0L),
                ASN1Sequence(listOf(
                    ASN1ObjectIdentifier(OID.EC_PUBLIC_KEY.oid),
                    ASN1ObjectIdentifier(OID.EC_CURVE_P256.oid),
                )),
                ASN1OctetString(
                    ASN1.encode(
                        ASN1Sequence(listOf(
                            ASN1Integer(1L),
                            ASN1OctetString(ByteString(ec2.d)),
                        ))
                    )
                ),
            ))
        )

        val localId = ByteString(13, 14, 15, 16)
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(ec2WithoutPubPkcs8, listOf(cert1), keyLocalId = localId, certLocalIds = listOf(localId)), null)
        }
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(buildUnencryptedPkcs12(ec2WithoutPubPkcs8, listOf(cert1)), null)
        }
    }

    @Test
    fun testLocalKeyIdWrongCertificateRejected() = runTest {
        val key1 = Crypto.createEcPrivateKey(EcCurve.P256)
        val key2 = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val cert1 = buildX509Cert(
            publicKey = key1.publicKey,
            signingKey = AsymmetricKey.anonymous(key1, Algorithm.ESP256),
            serialNumber = ASN1Integer(80L),
            subject = X500Name.fromName("CN=Cert 1,O=Multipaz"),
            issuer = X500Name.fromName("CN=Cert 1,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}
        val cert2 = buildX509Cert(
            publicKey = key2.publicKey,
            signingKey = AsymmetricKey.anonymous(key2, Algorithm.ESP256),
            serialNumber = ASN1Integer(81L),
            subject = X500Name.fromName("CN=Cert 2,O=Multipaz"),
            issuer = X500Name.fromName("CN=Cert 2,O=Multipaz"),
            validFrom = now - 1.days,
            validUntil = now + 1.days
        ) {}

        val key2Der = ASN1.encode(
            ASN1Sequence(listOf(
                ASN1Integer(0L),
                ASN1Sequence(listOf(
                    ASN1ObjectIdentifier(OID.EC_PUBLIC_KEY.oid),
                    ASN1ObjectIdentifier(OID.EC_CURVE_P256.oid),
                )),
                ASN1OctetString(
                    ASN1.encode(
                        ASN1Sequence(listOf(
                            ASN1Integer(1L),
                            ASN1OctetString(ByteString(key2.d)),
                        ))
                    )
                ),
            ))
        )
        val localId = ByteString(21, 22, 23, 24)
        // localKeyId points to cert1 even though key2 belongs to cert2.
        assertFailsWith<IllegalArgumentException> {
            Pkcs12.fromDer(
                buildUnencryptedPkcs12(
                    key2Der,
                    listOf(cert1, cert2),
                    keyLocalId = localId,
                    certLocalIds = listOf(localId, ByteString(99)),
                ),
                null,
            )
        }
    }
}
