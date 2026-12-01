package com.android.identity.android.mdoc.transport

import com.android.identity.android.util.IsoDepTransceiver
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodNfc
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.Nfc
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class LegacyTransportBoundsTest {

    @Test
    fun testReadNOctetsChunkedAndRejectsOversized() {
        assertEquals(0, ByteArrayInputStream(ByteArray(0)).readNOctets(0U).size)

        val payload = ByteArray(20 * 1024) { (it * 7).toByte() }
        val chunkedStream = object : InputStream() {
            private var offset = 0
            override fun read(): Int =
                if (offset < payload.size) payload[offset++].toInt() and 0xff else -1

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (offset >= payload.size) return -1
                val n = minOf(len, 1000, payload.size - offset)
                System.arraycopy(payload, offset, b, off, n)
                offset += n
                return n
            }
        }
        assertArrayEquals(payload, chunkedStream.readNOctets(payload.size.toUInt()))

        assertThrows(IllegalArgumentException::class.java) {
            ByteArrayInputStream(ByteArray(0)).readNOctets(MAX_L2CAP_MESSAGE_BYTES + 1U)
        }
    }

    @Test
    fun testDataTransportHttpReadMessageFromSocketBounds() {
        val context = RuntimeEnvironment.getApplication()
        val transport = DataTransportHttp(
            context = context,
            role = DataTransport.Role.MDOC,
            connectionMethod = null,
            options = DataTransportOptions.Builder().build(),
        )

        // Valid HTTP frame with arbitrary binary bytes
        val binaryBody = byteArrayOf(0x80.toByte(), 0xFF.toByte(), 0x00, 0x11, 0x22)
        val validRequest = (
            "POST / HTTP/1.1\r\n" +
                "Content-Length: ${binaryBody.size}\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII) + binaryBody
        assertArrayEquals(binaryBody, transport.readMessageFromSocket(ByteArrayInputStream(validRequest)))

        // Clean EOF returns empty array
        assertEquals(0, transport.readMessageFromSocket(ByteArrayInputStream(ByteArray(0)))!!.size)

        // Missing Content-Length rejected
        val missingCl = "POST / HTTP/1.1\r\nHost: localhost\r\n\r\n".toByteArray(Charsets.US_ASCII)
        assertNull(transport.readMessageFromSocket(ByteArrayInputStream(missingCl)))

        // Negative Content-Length rejected
        val negativeCl = "POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n".toByteArray(Charsets.US_ASCII)
        assertNull(transport.readMessageFromSocket(ByteArrayInputStream(negativeCl)))

        // Conflicting Content-Length rejected
        val conflictingCl = (
            "POST / HTTP/1.1\r\n" +
                "Content-Length: 4\r\n" +
                "Content-Length: 5\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        assertNull(transport.readMessageFromSocket(ByteArrayInputStream(conflictingCl)))

        // Oversized Content-Length (> 16 MiB) rejected
        val oversizedCl = "POST / HTTP/1.1\r\nContent-Length: 16777217\r\n\r\n"
            .toByteArray(Charsets.US_ASCII)
        assertNull(transport.readMessageFromSocket(ByteArrayInputStream(oversizedCl)))

        // Header line count > 128 rejected
        val manyHeaders = buildString {
            append("POST / HTTP/1.1\r\n")
            append("Content-Length: 1\r\n")
            repeat(128) { append("X-Pad: v\r\n") }
            append("\r\nA")
        }.toByteArray(Charsets.US_ASCII)
        assertNull(transport.readMessageFromSocket(ByteArrayInputStream(manyHeaders)))

        // Unterminated single header line > 16 KiB rejected before full stream EOF
        val hugeSingleHeader = ByteArray(16 * 1024 + 64) { 'A'.code.toByte() }
        assertNull(transport.readMessageFromSocket(ByteArrayInputStream(hugeSingleHeader)))
    }

    @Test
    fun testDataTransportNfcReaderRejectsEmptyChainingGetResponse() {
        val context = RuntimeEnvironment.getApplication()
        val reader = DataTransportNfc(
            context = context,
            role = DataTransport.Role.MDOC_READER,
            connectionMethod = MdocConnectionMethodNfc(0xffff, 0x10000),
            options = DataTransportOptions.Builder().build(),
        )
        val errorLatch = CountDownLatch(1)
        var capturedError: Throwable? = null
        val directExecutor = Executor { runnable -> runnable.run() }
        reader.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    capturedError = error
                    errorLatch.countDown()
                }
            },
            directExecutor,
        )
        reader.setIsoDepTransceiverForTesting(
            object : IsoDepTransceiver {
                override val maxTransceiveLength = 4096
                override val isExtendedLengthApduSupported = true
                override var isConnected = true
                override var timeout = 0
                override fun connect() {
                    isConnected = true
                }
                override fun close() {
                    isConnected = false
                }
                override fun transceive(data: ByteArray): ByteArray {
                    val cmd = CommandApdu.decode(data)
                    return when (cmd.ins) {
                        Nfc.INS_SELECT -> byteArrayOf(0x90.toByte(), 0x00)
                        Nfc.INS_ENVELOPE -> byteArrayOf(0x53, 0x05, 0x01, 0x02, 0x61, 0x00)
                        Nfc.INS_GET_RESPONSE -> byteArrayOf(0x61, 0x00)
                        else -> byteArrayOf(0x6F, 0x00)
                    }
                }
            }
        )
        reader.connect()
        reader.sendMessage(byteArrayOf(1, 2, 3))
        assertTrue(errorLatch.await(5, TimeUnit.SECONDS))
        assertTrue(capturedError?.message?.contains("empty payload") == true)
        reader.close()
    }
}
