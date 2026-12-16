package org.multipaz.compose

import kotlinx.io.bytestring.ByteString
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.zip.CRC32
import java.util.zip.Deflater
import kotlin.test.Test
import kotlin.test.assertEquals

class DecodeImageBoundsTest {

    private fun buildMinimalPng(width: Int, height: Int): ByteArray {
        fun pngChunk(type: String, data: ByteArray): ByteArray {
            val typeBytes = type.encodeToByteArray()
            val out = ByteArrayOutputStream()
            out.write(ByteBuffer.allocate(4).putInt(data.size).array())
            out.write(typeBytes)
            out.write(data)
            val crc = CRC32().apply {
                update(typeBytes)
                update(data)
            }.value.toInt()
            out.write(ByteBuffer.allocate(4).putInt(crc).array())
            return out.toByteArray()
        }

        val ihdr = ByteBuffer.allocate(13)
            .putInt(width)
            .putInt(height)
            .put(8) // bit depth
            .put(2) // RGB
            .put(0) // compression
            .put(0) // filter
            .put(0) // interlace
            .array()

        // Valid zlib-compressed scanlines for small images (e.g. 2x2), or minimal zlib block for header-only checks.
        val rawRows = if (width <= 8 && height <= 8) {
            ByteArray(height * (1 + width * 3))
        } else {
            byteArrayOf(0x00, 0x00, 0x00, 0x00)
        }
        val deflater = Deflater()
        deflater.setInput(rawRows)
        deflater.finish()
        val idatStream = ByteArrayOutputStream()
        val buf = ByteArray(128)
        while (!deflater.finished()) {
            val count = deflater.deflate(buf)
            idatStream.write(buf, 0, count)
        }
        deflater.end()

        return ByteArrayOutputStream().apply {
            write(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))
            write(pngChunk("IHDR", ihdr))
            write(pngChunk("IDAT", idatStream.toByteArray()))
            write(pngChunk("IEND", ByteArray(0)))
        }.toByteArray()
    }

    @Test
    fun decodeImageAcceptsSmallPngAndRejectsOversizedPng() {
        val validPng = ByteString(buildMinimalPng(width = 2, height = 2))
        val decoded = decodeImage(validPng)
        assertEquals(2, decoded.width)
        assertEquals(2, decoded.height)

        // 5000 x 5000 = 25 MP exceeds MAX_DECODED_IMAGE_PIXELS (16 MP)
        val oversizedPng = ByteString(buildMinimalPng(width = 5000, height = 5000))
        val rejected = decodeImage(oversizedPng)
        assertEquals(1, rejected.width)
        assertEquals(1, rejected.height)
    }
}
