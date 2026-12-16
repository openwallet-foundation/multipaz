package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.OID
import org.multipaz.testUtilSetupCryptoProvider
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PrivateKeyZeroingTest {

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    @Test
    fun testSecureZeroByteArray() {
        val bytes = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        bytes.secureZero()
        assertContentEquals(ByteArray(8), bytes)
    }

    @Test
    fun testEcPrivateKeyDoubleCoordinateZeroing() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256) as EcPrivateKeyDoubleCoordinate
        assertFalse(key.isDestroyed)

        val dReference = key.d
        assertTrue(dReference.any { it != 0.toByte() })

        val message = "Hello, world!".encodeToByteString()
        val signature = Crypto.sign(key, Algorithm.ES256, message)
        Crypto.checkSignature(key.publicKey, message, Algorithm.ES256, signature)

        // Close key and verify zeroing
        key.close()
        assertTrue(key.isDestroyed)

        // The backing array reference must now be all zeroes
        assertTrue(dReference.all { it == 0.toByte() })

        // Subsequent property accesses and crypto operations must fail
        assertFailsWith<IllegalStateException> { key.d }
        assertFailsWith<IllegalStateException> { key.toCoseKey() }
        assertFailsWith<IllegalStateException> { key.toPem() }
        assertFailsWith<IllegalStateException> { key.toJwk() }
        assertFailsWith<IllegalStateException> {
            Crypto.sign(key, Algorithm.ES256, message)
        }
    }

    @Test
    fun testEcPrivateKeyOkpZeroing() = runTest {
        if (!Crypto.supportedCurves.contains(EcCurve.ED25519)) {
            // If Ed25519 is not supported on this platform, create directly with synthetic data
            val d = ByteArray(32) { (it + 1).toByte() }
            val x = ByteArray(32) { (it + 33).toByte() }
            val key = EcPrivateKeyOkp(EcCurve.ED25519, d, ByteString(x))
            val dRef = key.d
            assertFalse(key.isDestroyed)

            key.close()
            assertTrue(key.isDestroyed)
            assertTrue(dRef.all { it == 0.toByte() })
            assertFailsWith<IllegalStateException> { key.d }
            assertFailsWith<IllegalStateException> { key.toCoseKey() }
            return@runTest
        }

        val key = Crypto.createEcPrivateKey(EcCurve.ED25519) as EcPrivateKeyOkp
        assertFalse(key.isDestroyed)

        val dReference = key.d
        assertTrue(dReference.any { it != 0.toByte() })

        key.close()
        assertTrue(key.isDestroyed)
        assertTrue(dReference.all { it == 0.toByte() })

        assertFailsWith<IllegalStateException> { key.d }
        assertFailsWith<IllegalStateException> { key.toCoseKey() }
    }

    @Test
    fun testRsaPrivateKeyZeroing() = runTest {
        val key = Crypto.createRsaPrivateKey(2048)
        assertFalse(key.isDestroyed)

        val privExp = key.privateExponent
        val p = key.p
        val q = key.q
        val dp = key.dp
        val dq = key.dq
        val qInv = key.qInv

        assertTrue(privExp.any { it != 0.toByte() })
        assertTrue(p?.any { it != 0.toByte() } == true)

        key.close()
        assertTrue(key.isDestroyed)

        assertTrue(privExp.all { it == 0.toByte() })
        p?.let { assertTrue(it.all { b -> b == 0.toByte() }) }
        q?.let { assertTrue(it.all { b -> b == 0.toByte() }) }
        dp?.let { assertTrue(it.all { b -> b == 0.toByte() }) }
        dq?.let { assertTrue(it.all { b -> b == 0.toByte() }) }
        qInv?.let { assertTrue(it.all { b -> b == 0.toByte() }) }

        assertFailsWith<IllegalStateException> { key.privateExponent }
        assertFailsWith<IllegalStateException> { key.p }
        assertFailsWith<IllegalStateException> { key.toCoseKey() }
        assertFailsWith<IllegalStateException> { key.toPem() }
        assertFailsWith<IllegalStateException> { key.toPkcs1() }
        assertFailsWith<IllegalStateException> { key.toPrivateKeyInfo() }
    }

    @Test
    fun testMlDsaPrivateKeyZeroing() = runTest {
        val originalBytes = ByteArray(32) { (it + 1).toByte() }
        val encodedBytes = originalBytes.copyOf()
        val pubBytes = ByteArray(1312) { 42.toByte() }
        val pubKey = MlDsaPublicKey(Algorithm.ML_DSA_44, ByteString(pubBytes))
        val key = MlDsaPrivateKey(Algorithm.ML_DSA_44, encodedBytes, pubKey)
        encodedBytes.secureZero()

        assertFalse(key.isDestroyed)
        val rawRef = key.encodedKeyMaterial
        assertContentEquals(originalBytes, rawRef)

        val encodedCopy = key.encoded
        assertContentEquals(originalBytes, encodedCopy)
        encodedCopy.secureZero()
        assertContentEquals(originalBytes, key.encodedKeyMaterial)

        val dup = key.duplicate()
        val dupRef = dup.encodedKeyMaterial

        key.close()
        assertTrue(key.isDestroyed)
        assertTrue(rawRef.all { it == 0.toByte() })

        assertFailsWith<IllegalStateException> { key.encoded }
        assertFailsWith<IllegalStateException> { key.encodedKeyMaterial }
        assertFailsWith<IllegalStateException> { key.duplicate() }
        assertFailsWith<IllegalStateException> { key.toCoseKey() }
        assertFailsWith<IllegalStateException> { key.toPkcs8() }

        assertFalse(dup.isDestroyed)
        assertContentEquals(originalBytes, dupRef)
        dup.close()
        assertTrue(dup.isDestroyed)
        assertTrue(dupRef.all { it == 0.toByte() })
    }

    @Test
    fun testMlKemPrivateKeyZeroing() = runTest {
        val originalBytes = ByteArray(64) { (it + 1).toByte() }
        val encodedBytes = originalBytes.copyOf()
        val pubBytes = ByteArray(800) { 42.toByte() }
        val pubKey = MlKemPublicKey(Algorithm.ML_KEM_512, ByteString(pubBytes))
        val key = MlKemPrivateKey(Algorithm.ML_KEM_512, encodedBytes, pubKey)
        encodedBytes.secureZero()

        assertFalse(key.isDestroyed)
        val rawRef = key.encodedKeyMaterial
        assertContentEquals(originalBytes, rawRef)

        val encodedCopy = key.encoded
        assertContentEquals(originalBytes, encodedCopy)
        encodedCopy.secureZero()
        assertContentEquals(originalBytes, key.encodedKeyMaterial)

        val dup = key.duplicate()
        val dupRef = dup.encodedKeyMaterial

        key.close()
        assertTrue(key.isDestroyed)
        assertTrue(rawRef.all { it == 0.toByte() })

        assertFailsWith<IllegalStateException> { key.encoded }
        assertFailsWith<IllegalStateException> { key.encodedKeyMaterial }
        assertFailsWith<IllegalStateException> { key.duplicate() }
        assertFailsWith<IllegalStateException> { key.toCoseKey() }
        assertFailsWith<IllegalStateException> { key.toPkcs8() }

        assertFalse(dup.isDestroyed)
        assertContentEquals(originalBytes, dupRef)
        dup.close()
        assertTrue(dup.isDestroyed)
        assertTrue(dupRef.all { it == 0.toByte() })
    }

    @Test
    fun testHybridPrivateKeyZeroing() = runTest {
        val alg = Algorithm.ML_DSA_44_ES256
        if (alg !in Crypto.supportedHybridSigningAlgorithms) {
            return@runTest
        }
        val key = Crypto.createHybridPrivateKey(alg)
        assertFalse(key.isDestroyed)
        val rawRef = key.encodedKeyMaterial
        assertTrue(rawRef.any { it != 0.toByte() })

        val encodedCopy = key.encoded
        assertContentEquals(rawRef, encodedCopy)
        encodedCopy.secureZero()
        assertTrue(rawRef.any { it != 0.toByte() })

        val dup = key.duplicate()
        assertFalse(dup.isDestroyed)
        val dupRef = dup.encodedKeyMaterial

        key.close()
        assertTrue(key.isDestroyed)
        assertTrue(rawRef.all { it == 0.toByte() })
        assertTrue(key.pqPrivateKey.isDestroyed)
        assertTrue(key.traditionalPrivateKey.isDestroyed)

        assertFailsWith<IllegalStateException> { key.encoded }
        assertFailsWith<IllegalStateException> { key.encodedKeyMaterial }
        assertFailsWith<IllegalStateException> { key.toPkcs8() }
        assertFailsWith<IllegalStateException> { key.toPem() }
        assertFailsWith<IllegalStateException> { key.toCoseKey() }
        assertFailsWith<IllegalStateException> { key.toJwk() }
        assertFailsWith<IllegalStateException> { key.duplicate() }

        // Idempotent close
        key.close()

        // Duplicate remains usable after original is closed
        val msg = "Hybrid duplicate sign test".encodeToByteString()
        val sig = Crypto.sign(dup, alg, msg)
        Crypto.checkSignature(dup.publicKey, msg, alg, sig)
        dup.close()
        assertTrue(dup.isDestroyed)
        assertTrue(dupRef.all { it == 0.toByte() })
    }

    @Test
    fun testHybridKemPrivateKeyZeroing() = runTest {
        val seedOriginal = ByteArray(HybridKem.SEED_SIZE) { (it + 7).toByte() }
        val seedInput = seedOriginal.copyOf()
        val pubKey = HybridKemPublicKey(Algorithm.MLKEM768_X25519, ByteString(ByteArray(1216) { 0x33.toByte() }))
        val syntheticKey = HybridKemPrivateKey(Algorithm.MLKEM768_X25519, seedInput, pubKey)
        seedInput.secureZero()

        assertFalse(syntheticKey.isDestroyed)
        assertTrue(syntheticKey.hasSeed)
        val synthRef = syntheticKey.encodedKeyMaterial
        assertContentEquals(seedOriginal, synthRef)
        assertFalse(syntheticKey.toString().contains("07"))

        val synthCopy = syntheticKey.encoded
        assertContentEquals(seedOriginal, synthCopy)
        synthCopy.secureZero()
        assertContentEquals(seedOriginal, syntheticKey.encodedKeyMaterial)

        val synthDup = syntheticKey.duplicate()
        val synthDupRef = synthDup.encodedKeyMaterial
        syntheticKey.close()
        assertTrue(syntheticKey.isDestroyed)
        assertTrue(synthRef.all { it == 0.toByte() })
        syntheticKey.close()

        assertFailsWith<IllegalStateException> { syntheticKey.encoded }
        assertFailsWith<IllegalStateException> { syntheticKey.encodedKeyMaterial }
        assertFailsWith<IllegalStateException> { syntheticKey.duplicate() }
        assertFailsWith<IllegalStateException> { syntheticKey.toCoseKey() }
        assertFailsWith<IllegalStateException> { syntheticKey.toJwk() }

        assertFalse(synthDup.isDestroyed)
        assertContentEquals(seedOriginal, synthDup.encoded)
        synthDup.close()
        assertTrue(synthDup.isDestroyed)
        assertTrue(synthDupRef.all { it == 0.toByte() })

        val alg = Algorithm.MLKEM768_X25519
        if (alg !in Crypto.supportedHybridKemAlgorithms) {
            return@runTest
        }
        val key = Crypto.createHybridKemPrivateKey(alg)
        val dup = key.duplicate()
        val encap = Crypto.kemEncapsulate(key.publicKey)
        val rawSeedRef = if (key.hasSeed) key.encodedKeyMaterial else null
        val compRefs = key.componentKeys

        key.close()
        assertTrue(key.isDestroyed)
        rawSeedRef?.let { assertTrue(it.all { b -> b == 0.toByte() }) }
        compRefs?.let { (pq, trad) ->
            assertTrue(pq.isDestroyed)
            assertTrue(trad.isDestroyed)
        }
        assertFailsWith<IllegalStateException> { key.duplicate() }
        assertFailsWith<IllegalStateException> { Crypto.kemDecapsulate(key, encap.ciphertext) }

        Crypto.kemDecapsulate(dup, encap.ciphertext).use { decap ->
            assertEquals(encap.sharedSecret, decap)
        }
        encap.close()
        dup.close()
        assertTrue(dup.isDestroyed)
    }

    @Test
    fun testAutoCloseableUseBlock() = runTest {
        var keyRef: EcPrivateKey? = null
        var dRef: ByteArray? = null

        Crypto.createEcPrivateKey(EcCurve.P256).use { key ->
            keyRef = key
            dRef = key.d
            assertFalse(key.isDestroyed)
            assertTrue(dRef!!.any { it != 0.toByte() })
        }

        assertTrue(keyRef!!.isDestroyed)
        assertTrue(dRef!!.all { it == 0.toByte() })
    }

    @Test
    fun testAutoCloseableUseBlockOnException() = runTest {
        var keyRef: EcPrivateKey? = null
        var dRef: ByteArray? = null

        try {
            Crypto.createEcPrivateKey(EcCurve.P256).use { key ->
                keyRef = key
                dRef = key.d
                throw IllegalArgumentException("Deliberate test failure")
            }
        } catch (_: IllegalArgumentException) {
            // Expected
        }

        assertTrue(keyRef!!.isDestroyed)
        assertTrue(dRef!!.all { it == 0.toByte() })
    }

    @Test
    fun testToStringDoesNotLeakSecrets() = runTest {
        val ecKey = Crypto.createEcPrivateKey(EcCurve.P256) as EcPrivateKeyDoubleCoordinate
        val rsaKey = Crypto.createRsaPrivateKey(2048)
        val mlDsaKey = MlDsaPrivateKey(
            Algorithm.ML_DSA_44,
            ByteArray(32) { 0xab.toByte() },
            MlDsaPublicKey(Algorithm.ML_DSA_44, ByteString(ByteArray(1312)))
        )

        val ecString = ecKey.toString()
        val rsaString = rsaKey.toString()
        val mlDsaString = mlDsaKey.toString()

        assertFalse(ecString.contains(" d="))
        assertFalse(ecString.contains(ecKey.d.joinToString()))

        assertFalse(rsaString.contains("privateExponent"))
        assertFalse(rsaString.contains("qInv"))

        assertFalse(mlDsaString.contains("ab"))
    }

    @Test
    fun testDuplicate() = runTest {
        val ecKey = Crypto.createEcPrivateKey(EcCurve.P256) as EcPrivateKeyDoubleCoordinate
        val ecDup = ecKey.duplicate()
        assertFalse(ecDup.isDestroyed)
        assertEquals(ecKey.curve, ecDup.curve)
        assertEquals(ecKey.x, ecDup.x)
        assertEquals(ecKey.y, ecDup.y)
        assertContentEquals(ecKey.d, ecDup.d)

        // Close original key
        ecKey.close()
        assertTrue(ecKey.isDestroyed)
        assertFalse(ecDup.isDestroyed)

        // Duplicate must still be usable for operations
        val message = "Test message".encodeToByteString()
        val signature = Crypto.sign(ecDup, Algorithm.ES256, message)
        Crypto.checkSignature(ecDup.publicKey, message, Algorithm.ES256, signature)

        // Close duplicate
        ecDup.close()
        assertTrue(ecDup.isDestroyed)
        assertFailsWith<IllegalStateException> { ecDup.d }

        // Test with RSA
        val rsaKey = Crypto.createRsaPrivateKey(2048)
        val rsaDup = rsaKey.duplicate()
        assertFalse(rsaDup.isDestroyed)
        assertEquals(rsaKey.publicKey, rsaDup.publicKey)
        rsaKey.close()
        assertTrue(rsaKey.isDestroyed)
        assertFalse(rsaDup.isDestroyed)
        val rsaSig = Crypto.sign(rsaDup, Algorithm.RS256, message)
        Crypto.checkSignature(rsaDup.publicKey, message, Algorithm.RS256, rsaSig)
        rsaDup.close()
        assertTrue(rsaDup.isDestroyed)

        // Test with OKP
        if (Crypto.supportedCurves.contains(EcCurve.ED25519)) {
            val edKey = Crypto.createEcPrivateKey(EcCurve.ED25519) as EcPrivateKeyOkp
            val edDup = edKey.duplicate()
            assertFalse(edDup.isDestroyed)
            edKey.close()
            assertTrue(edKey.isDestroyed)
            assertFalse(edDup.isDestroyed)
            val edSig = Crypto.sign(edDup, Algorithm.EDDSA, message)
            Crypto.checkSignature(edDup.publicKey, message, Algorithm.EDDSA, edSig)
            edDup.close()
            assertTrue(edDup.isDestroyed)
        }
    }

    @Test
    fun testDuplicateDestroyedKeyFails() = runTest {
        val ecKey = Crypto.createEcPrivateKey(EcCurve.P256)
        ecKey.close()
        assertTrue(ecKey.isDestroyed)
        assertFailsWith<IllegalStateException> {
            ecKey.duplicate()
        }
    }

    @Test
    fun testSensitiveDerPrivateKeyRoundTripsAndValidation() = runTest {
        // EC P-256 PEM roundtrip via EcPrivateKey.fromPem and PrivateKey.fromPem
        Crypto.createEcPrivateKey(EcCurve.P256).use { ecKey ->
            val pem = ecKey.toPem()
            EcPrivateKey.fromPem(pem, ecKey.publicKey).use { parsed1 ->
                assertEquals(ecKey, parsed1)
            }
            PrivateKey.fromPem(pem, ecKey.publicKey).use { parsed2 ->
                assertEquals(ecKey, parsed2)
            }
        }
        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            Crypto.createEcPrivateKey(EcCurve.ED25519).use { edKey ->
                val pem = edKey.toPem()
                PrivateKey.fromPem(pem, edKey.publicKey).use { parsed ->
                    assertEquals(edKey, parsed)
                }
            }
        }

        // RSA PKCS#1, PKCS#8, and PEM roundtrips + output copy independence
        Crypto.createRsaPrivateKey(2048).use { rsaKey ->
            val pkcs1 = rsaKey.toPkcs1()
            val pkcs8 = rsaKey.toPrivateKeyInfo()
            val pem = rsaKey.toPem()

            RsaPrivateKey.fromPkcs1(pkcs1).use { parsed1 ->
                assertEquals(rsaKey, parsed1)
                pkcs1.secureZero()
                assertFalse(rsaKey.isDestroyed)
                assertFalse(parsed1.isDestroyed)
                assertEquals(rsaKey, parsed1)
            }
            RsaPrivateKey.fromPrivateKeyInfo(pkcs8).use { parsed8 ->
                assertEquals(rsaKey, parsed8)
                pkcs8.secureZero()
                assertEquals(rsaKey, parsed8)
            }
            PrivateKey.fromPem(pem).use { parsedPem ->
                assertEquals(rsaKey, parsedPem)
            }
        }

        // ML-DSA PKCS#8 & PEM (seed + expanded)
        val mlDsaSeed = ByteArray(32) { (it + 11).toByte() }
        val mlDsaPub = MlDsaPublicKey(Algorithm.ML_DSA_44, ByteString(ByteArray(1312) { 0x11.toByte() }))
        MlDsaPrivateKey(Algorithm.ML_DSA_44, mlDsaSeed, mlDsaPub).use { dsaKey ->
            val pkcs8 = dsaKey.toPkcs8()
            MlDsaPrivateKey.fromPkcs8(pkcs8, mlDsaPub).use { parsed ->
                assertEquals(dsaKey, parsed)
            }
            PrivateKey.fromPem(dsaKey.toPem(), mlDsaPub).use { parsed ->
                assertEquals(dsaKey, parsed)
            }
        }
        val mlDsaExpanded = ByteArray(2560) { ((it * 7) and 0xff).toByte() }
        MlDsaPrivateKey(Algorithm.ML_DSA_44, mlDsaExpanded, mlDsaPub).use { expandedKey ->
            MlDsaPrivateKey.fromPkcs8(expandedKey.toPkcs8(), mlDsaPub).use { parsed ->
                assertEquals(expandedKey, parsed)
            }
        }

        // ML-KEM PKCS#8 & PEM
        val mlKemSeed = ByteArray(64) { (it + 21).toByte() }
        val mlKemPub = MlKemPublicKey(Algorithm.ML_KEM_768, ByteString(ByteArray(1184) { 0x22.toByte() }))
        MlKemPrivateKey(Algorithm.ML_KEM_768, mlKemSeed, mlKemPub).use { kemKey ->
            MlKemPrivateKey.fromPkcs8(kemKey.toPkcs8(), mlKemPub).use { parsed ->
                assertEquals(kemKey, parsed)
            }
            PrivateKey.fromPem(kemKey.toPem(), mlKemPub).use { parsed ->
                assertEquals(kemKey, parsed)
            }
        }

        // Hybrid signing PKCS#8 & PEM
        if (Algorithm.ML_DSA_44_ES256 in Crypto.supportedHybridSigningAlgorithms) {
            Crypto.createHybridPrivateKey(Algorithm.ML_DSA_44_ES256).use { hybridKey ->
                HybridPrivateKey.fromPkcs8(hybridKey.toPkcs8(), hybridKey.publicKey).use { parsed ->
                    assertEquals(hybridKey, parsed)
                }
                PrivateKey.fromPem(hybridKey.toPem(), hybridKey.publicKey).use { parsed ->
                    assertEquals(hybridKey, parsed)
                }
            }
        }

        // Negative DER parsing tests
        assertFailsWith<IllegalArgumentException> {
            RsaPrivateKey.fromPkcs1(byteArrayOf(0x30, 0x05, 0x02, 0x01))
        }
        val rsaValidPkcs1 = Crypto.createRsaPrivateKey(2048).use { it.toPkcs1() }
        assertFailsWith<IllegalArgumentException> {
            RsaPrivateKey.fromPkcs1(rsaValidPkcs1 + byteArrayOf(0x00))
        }
        val nonMinimalIntDer = ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(ByteString(0x00, 0x00)),
                    ASN1Integer(1L),
                    ASN1Integer(1L),
                    ASN1Integer(1L),
                )
            )
        ).toByteArray()
        assertFailsWith<IllegalArgumentException> {
            RsaPrivateKey.fromPkcs1(nonMinimalIntDer)
        }
        val negativeExponentDer = ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(0L),
                    ASN1Integer(1L),
                    ASN1Integer(1L),
                    ASN1Integer(ByteString(0xff.toByte())),
                )
            )
        ).toByteArray()
        assertFailsWith<IllegalArgumentException> {
            RsaPrivateKey.fromPkcs1(negativeExponentDer)
        }
        val badOidPkcs8 = ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(0L),
                    ASN1Sequence(listOf(ASN1ObjectIdentifier(OID.EC_PUBLIC_KEY.oid))),
                    ASN1OctetString(ByteString(ByteArray(32)))
                )
            )
        ).toByteArray()
        assertFailsWith<IllegalArgumentException> {
            MlDsaPrivateKey.fromPkcs8(badOidPkcs8, mlDsaPub)
        }
        assertFailsWith<IllegalArgumentException> {
            MlKemPrivateKey.fromPkcs8(badOidPkcs8, mlKemPub)
        }
        assertFailsWith<IllegalArgumentException> {
            RsaPrivateKey.fromPrivateKeyInfo(badOidPkcs8)
        }
    }
}
