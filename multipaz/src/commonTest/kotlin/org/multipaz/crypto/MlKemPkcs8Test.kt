package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.OID
import org.multipaz.asn1.SensitiveDer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

class MlKemPkcs8Test {
    // Synthetic data for the wire format tests. Construct the three RFC 9935 choices
    // independently of MlKemPrivateKey.toPkcs8() so a symmetric encoding bug cannot pass.
    private val seed = ByteArray(64) { it.toByte() }
    private val taggedSeed = byteArrayOf(0x80.toByte(), 64) + seed
    private val publicKey = MlKemPublicKey(Algorithm.ML_KEM_768, ByteString(ByteArray(1184)))

    private fun pkcs8(inner: ByteArray, oid: OID = OID.ML_KEM_768): ByteArray =
        SensitiveDer.encodeSequence(
            SensitiveDer.encodeInteger(0),
            SensitiveDer.encodeSequence(SensitiveDer.encodeOid(oid.oid)),
            SensitiveDer.encodeOctetString(inner)
        )

    @Test
    fun seedAndLegacySeedExportAsTaggedSeed() {
        for (input in listOf(taggedSeed, seed)) {
            MlKemPrivateKey.fromPkcs8(pkcs8(input), publicKey).use { key ->
                assertContentEquals(seed, key.encodedKeyMaterial)
                assertContentEquals(pkcs8(taggedSeed), key.toPkcs8())
            }
        }
    }

    @Test
    fun expandedAndCombinedKeysRespectParameterSet() {
        checkChoices(OID.ML_KEM_512, Algorithm.ML_KEM_512, publicSize = 800, expandedSize = 1632)
        checkChoices(OID.ML_KEM_768, Algorithm.ML_KEM_768, publicSize = 1184, expandedSize = 2400)
        checkChoices(OID.ML_KEM_1024, Algorithm.ML_KEM_1024, publicSize = 1568, expandedSize = 3168)
    }

    private fun checkChoices(oid: OID, algorithm: Algorithm, publicSize: Int, expandedSize: Int) {
        val publicKey = MlKemPublicKey(algorithm, ByteString(ByteArray(publicSize)))
        val expanded = ByteArray(expandedSize) { (it + 1).toByte() }
        val expandedDer = SensitiveDer.encodeOctetString(expanded)
        val both = SensitiveDer.encodeSequence(SensitiveDer.encodeOctetString(seed), expandedDer)
        MlKemPrivateKey.fromPkcs8(pkcs8(expandedDer, oid), publicKey).use { key ->
            assertContentEquals(expanded, key.encodedKeyMaterial)
            assertContentEquals(pkcs8(expandedDer, oid), key.toPkcs8())
        }
        MlKemPrivateKey.fromPkcs8(pkcs8(both, oid), publicKey).use { key ->
            assertContentEquals(seed, key.encodedKeyMaterial)
            assertContentEquals(pkcs8(taggedSeed, oid), key.toPkcs8())
        }
    }

    @Test
    fun rejectsAlgorithmParametersAndMismatchedSizes() {
        val withNullParameter = SensitiveDer.encodeSequence(
            SensitiveDer.encodeInteger(0),
            SensitiveDer.encodeSequence(SensitiveDer.encodeOid(OID.ML_KEM_768.oid), SensitiveDer.encodeNull()),
            SensitiveDer.encodeOctetString(taggedSeed)
        )
        assertFailsWith<IllegalArgumentException> {
            MlKemPrivateKey.fromPkcs8(withNullParameter, publicKey).close()
        }
        assertFailsWith<IllegalArgumentException> {
            MlKemPrivateKey(Algorithm.ML_KEM_768, ByteArray(1632), publicKey).close()
        }
    }

    @Test
    fun rejectsMalformedChoices() {
        val seedOctets = SensitiveDer.encodeOctetString(seed)
        val expanded = SensitiveDer.encodeOctetString(ByteArray(2400))
        val wrongSize = SensitiveDer.encodeOctetString(ByteArray(1632))
        for (inner in listOf(
            byteArrayOf(),
            byteArrayOf(0x81.toByte(), 64) + seed,
            byteArrayOf(0xa0.toByte(), 64) + seed,
            byteArrayOf(0x80.toByte(), 63) + seed.copyOf(63),
            taggedSeed.copyOf(65),
            taggedSeed + 0.toByte(),
            seedOctets,
            wrongSize,
            SensitiveDer.encodeSequence(seedOctets),
            SensitiveDer.encodeSequence(taggedSeed, expanded),
            SensitiveDer.encodeSequence(SensitiveDer.encodeOctetString(ByteArray(63)), expanded),
            SensitiveDer.encodeSequence(seedOctets, wrongSize),
            SensitiveDer.encodeSequence(seedOctets, expanded, seedOctets)
        )) {
            assertFailsWith<IllegalArgumentException> {
                MlKemPrivateKey.fromPkcs8(pkcs8(inner), publicKey).close()
            }
        }
    }
}
