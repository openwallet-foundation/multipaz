package org.multipaz.util

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CompressionTests {
    
    @Test fun roundTripLevel0() = runTest { roundTrip(0) }
    @Test fun roundTripLevel1() = runTest { roundTrip(1) }
    @Test fun roundTripLevel2() = runTest { roundTrip(2) }
    @Test fun roundTripLevel3() = runTest { roundTrip(3) }
    @Test fun roundTripLevel4() = runTest { roundTrip(4) }
    @Test fun roundTripLevel5() = runTest { roundTrip(5) }
    @Test fun roundTripLevel6() = runTest { roundTrip(6) }
    @Test fun roundTripLevel7() = runTest { roundTrip(7) }
    @Test fun roundTripLevel8() = runTest { roundTrip(8) }
    @Test fun roundTripLevel9() = runTest { roundTrip(9) }

    suspend fun roundTrip(level: Int) {
        val sb = StringBuilder()
        repeat(1000) {
            sb.append("Hello Multipaz!\n")
        }
        val data = sb.toString().encodeToByteString()

        val compressedData = data.deflate(level)
        if (level > 0) {
            assertTrue(compressedData.size < data.size)
        }
        val decompressedData = compressedData.inflate()
        assertEquals(data, decompressedData)
    }

    @Test
    fun testVector() = runTest {
        val sb = StringBuilder()
        repeat(1000) {
            sb.append("Hello Multipaz!\n")
        }
        val expectedData = sb.toString().encodeToByteString()

        val knownCompressedDataBase64Url =
            "7cehDcAgEABA3ynoNm8YAoFo8gkIMEzPIL1zFz1zlLpzfbOd9wl3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3f_5S8"
        val decompressedData = knownCompressedDataBase64Url.fromBase64Url().inflate()
        assertEquals(expectedData, decompressedData)
    }

    @Test
    fun inflateWithUnsupportedLevel() = runTest {
        assertFailsWith(IllegalArgumentException::class) { ByteString(1, 2).deflate(-10) }
        assertFailsWith(IllegalArgumentException::class) { ByteString(1, 2).deflate(-1) }
        assertFailsWith(IllegalArgumentException::class) { ByteString(1, 2).deflate(10) }
        assertFailsWith(IllegalArgumentException::class) { ByteString(1, 2).deflate(11) }
    }

    @Test
    fun inflateWithInvalidData() = runTest {
        assertFailsWith(IllegalArgumentException::class) {
            ByteString(1, 2).inflate()
        }
    }

    @Test
    fun zlibRoundtripFixed() = runTest {
        // NB: StatusListTest also indirectly tests some pre-defined compressed data.
        val data = ByteString(42, 57, 70, 11, 17)
        assertEquals(data, data.zlibDeflate().zlibInflate())
    }

    @Test
    fun zlibHeader() = runTest {
        val data = ByteString(42, 57, 70, 11, 17)
        val compressed = data.zlibDeflate().toByteArray()
        compressed[0] = 0
        assertFailsWith(IllegalArgumentException::class) {
            ByteString(compressed).zlibInflate()
        }
    }

    @Test
    fun zlibHeaderAnyCompressionLevel() = runTest {
        // FLEVEL, the upper two bits of the second header byte, depends on the compression level
        // used by the producer: 0x7801 for level 1, 0x785E for 2-5, 0x789C for 6 and 0x78DA for
        // 7-9. Level 6 is the default for java.util.zip.Deflater, Python zlib and Node zlib, so
        // rejecting anything other than 0x78DA rejects most producers.
        val expected = "Hello, Multipaz!".encodeToByteString()
        // "Hello, Multipaz!" deflated at level 6, header 0x789C.
        val level6 = ByteString(
            120, -100, -13, 72, -51, -55, -55, -41, 81, -16, 45, -51, 41, -55, 44, 72,
            -84, 82, 4, 0, 48, 69, 5, -72
        )
        // The same data at level 1, header 0x7801.
        val level1 = ByteString(
            120, 1, -13, 72, -51, -55, -55, -41, 81, -16, 45, -51, 41, -55, 44, 72,
            -84, 82, 4, 0, 48, 69, 5, -72
        )
        assertEquals(expected, level6.zlibInflate())
        assertEquals(expected, level1.zlibInflate())
    }

    @Test
    fun zlibHeaderRejectsInvalid() = runTest {
        val data = ByteString(42, 57, 70, 11, 17)
        val compressed = data.zlibDeflate().toByteArray()

        // Compression method other than DEFLATE.
        val wrongMethod = compressed.copyOf()
        wrongMethod[0] = 0x79
        assertFailsWith(IllegalArgumentException::class) { ByteString(wrongMethod).zlibInflate() }

        // FCHECK does not make CMF*256 + FLG a multiple of 31.
        val badCheck = compressed.copyOf()
        badCheck[1] = (compressed[1].toInt() xor 1).toByte()
        assertFailsWith(IllegalArgumentException::class) { ByteString(badCheck).zlibInflate() }

        // A preset dictionary is not supported: FDICT set, FCHECK adjusted to stay valid.
        val presetDict = compressed.copyOf()
        presetDict[1] = 0xBB.toByte()
        assertFailsWith(IllegalArgumentException::class) { ByteString(presetDict).zlibInflate() }

        assertFailsWith(IllegalArgumentException::class) { ByteString(120, -38).zlibInflate() }
    }

    @Test
    fun zlibChecksum() = runTest {
        val data = ByteString(42, 57, 70, 11, 17)
        val compressed = data.zlibDeflate().toByteArray()
        compressed[compressed.size - 1] = 0
        assertFailsWith(IllegalArgumentException::class) {
            ByteString(compressed).zlibInflate()
        }
    }

    @Test
    fun zlibRoundtripRandom() = runTest {
        val data = ByteString(Random.nextBytes(64000))
        assertEquals(data, data.zlibDeflate().zlibInflate())
    }

    @Test
    fun inflateMaxSizeExactBoundary() = runTest {
        for (size in listOf(1, 4096, 4097, 10_000)) {
            val data = ByteString(ByteArray(size) { (it % 251).toByte() })
            val compressed = data.deflate(9)
            assertEquals(data, compressed.inflate(maxSize = size))
            assertFailsWith<IllegalArgumentException> {
                compressed.inflate(maxSize = size - 1)
            }
        }
    }

    @Test
    fun inflateMaxSizeZeroAndInvalid() = runTest {
        val emptyCompressed = ByteString().deflate()
        assertEquals(ByteString(), emptyCompressed.inflate(maxSize = 0))

        val singleByteCompressed = ByteString(42).deflate()
        assertFailsWith<IllegalArgumentException> {
            singleByteCompressed.inflate(maxSize = 0)
        }

        assertFailsWith<IllegalArgumentException> {
            ByteString().inflate()
        }

        val sampleCompressed = ByteString(1, 2, 3).deflate()
        assertFailsWith<IllegalArgumentException> {
            sampleCompressed.inflate(maxSize = -1)
        }
        assertFailsWith<IllegalArgumentException> {
            sampleCompressed.inflate(maxSize = Int.MIN_VALUE)
        }
    }

    @Test
    fun inflateRejectsDecompressionBomb() = runTest {
        val bombPlaintext = ByteString(ByteArray(8 * 1024 * 1024) { 'A'.code.toByte() })
        val compressedBomb = bombPlaintext.deflate(9)
        assertTrue(compressedBomb.size < 32 * 1024)
        assertFailsWith<IllegalArgumentException> {
            compressedBomb.inflate(maxSize = 64 * 1024)
        }
    }

    @Test
    fun zlibInflateMaxSizeBoundaryAndBomb() = runTest {
        val data = ByteString(ByteArray(5000) { (it % 251).toByte() })
        val compressed = data.zlibDeflate()
        assertEquals(data, compressed.zlibInflate(maxSize = data.size))
        assertFailsWith<IllegalArgumentException> {
            compressed.zlibInflate(maxSize = data.size - 1)
        }
        assertFailsWith<IllegalArgumentException> {
            compressed.zlibInflate(maxSize = -1)
        }

        val bombPlaintext = ByteString(ByteArray(256 * 1024) { 'A'.code.toByte() })
        val compressedBomb = bombPlaintext.zlibDeflate()
        assertFailsWith<IllegalArgumentException> {
            compressedBomb.zlibInflate(maxSize = 1024)
        }
    }
}