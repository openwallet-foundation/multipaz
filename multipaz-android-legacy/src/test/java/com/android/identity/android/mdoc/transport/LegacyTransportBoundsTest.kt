package com.android.identity.android.mdoc.transport

import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.content.Context
import com.android.identity.android.util.IsoDepTransceiver
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethod
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodNfc
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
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
import java.util.UUID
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

    private class TestDataTransport(
        context: Context,
    ) : DataTransport(
        context = context,
        role = Role.MDOC,
        options = DataTransportOptions.Builder().build(),
    ) {
        override val connectionMethodForTransport: MdocConnectionMethod
            get() = MdocConnectionMethodNfc(0xffff, 0x10000)

        override fun setEDeviceKeyBytes(encodedEDeviceKeyBytes: ByteArray) {}
        override fun connect() {}
        override fun close() {
            inhibitCallbacks()
        }
        override fun sendMessage(data: ByteArray) {}
        override fun sendTransportSpecificTerminationMessage() {}
        override fun supportsTransportSpecificTerminationMessage(): Boolean = false

        fun emitMessage(data: ByteArray) {
            reportMessageReceived(data)
        }
    }

    @Test
    fun testDataTransportIncomingQueueCountAndByteBounds() {
        val context = RuntimeEnvironment.getApplication()
        val directExecutor = Executor { runnable -> runnable.run() }

        // Positive control: count capacity and draining works; 9 MiB messages succeed if drained.
        val positiveTransport = TestDataTransport(context)
        val positiveErrors = mutableListOf<Throwable>()
        positiveTransport.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    positiveErrors.add(error)
                }
            },
            directExecutor,
        )
        repeat(DataTransport.MAX_QUEUED_MESSAGES) { i ->
            positiveTransport.emitMessage(byteArrayOf(i.toByte()))
        }
        repeat(DataTransport.MAX_QUEUED_MESSAGES) {
            assertNotNull(positiveTransport.getMessage())
        }
        positiveTransport.emitMessage(byteArrayOf(0x7F))
        assertNotNull(positiveTransport.getMessage())
        val nineMib = ByteArray(9 * 1024 * 1024)
        positiveTransport.emitMessage(nineMib)
        assertEquals(nineMib.size, positiveTransport.getMessage()!!.size)
        positiveTransport.emitMessage(nineMib)
        assertEquals(nineMib.size, positiveTransport.getMessage()!!.size)
        assertTrue(positiveErrors.isEmpty())
        positiveTransport.close()

        // Count overflow: 65th unconsumed message triggers onError once, clears queue, drops further messages.
        val countOverflowTransport = TestDataTransport(context)
        val countErrors = mutableListOf<Throwable>()
        countOverflowTransport.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    countErrors.add(error)
                }
            },
            directExecutor,
        )
        repeat(DataTransport.MAX_QUEUED_MESSAGES) {
            countOverflowTransport.emitMessage(byteArrayOf(1))
        }
        assertTrue(countErrors.isEmpty())
        countOverflowTransport.emitMessage(byteArrayOf(2))
        countOverflowTransport.emitMessage(byteArrayOf(3))
        assertEquals(1, countErrors.size)
        assertTrue(countErrors[0].message!!.contains("maximum count"))
        assertNull(countOverflowTransport.getMessage())
        countOverflowTransport.close()

        // Byte overflow: two unconsumed 9 MiB messages (> 16 MiB) trigger onError once and clear queue.
        val byteOverflowTransport = TestDataTransport(context)
        val byteErrors = mutableListOf<Throwable>()
        byteOverflowTransport.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    byteErrors.add(error)
                }
            },
            directExecutor,
        )
        byteOverflowTransport.emitMessage(nineMib)
        assertTrue(byteErrors.isEmpty())
        byteOverflowTransport.emitMessage(nineMib)
        byteOverflowTransport.emitMessage(byteArrayOf(1))
        assertEquals(1, byteErrors.size)
        assertTrue(byteErrors[0].message!!.contains("maximum size"))
        assertNull(byteOverflowTransport.getMessage())
        byteOverflowTransport.close()
    }

    @Test
    fun testGattServerAndClientRejectOversizedAndInhibitSubsequentWrites() {
        val context = RuntimeEnvironment.getApplication()
        val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val remoteDevice = bluetoothManager.adapter.getRemoteDevice("00:11:22:33:44:55")

        val serviceUuid = UUID.fromString("0000fff0-0000-1000-8000-00805f9b34fb")
        val stateUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val c2sUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val s2cUuid = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")

        val stateChar = BluetoothGattCharacteristic(
            stateUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val c2sChar = BluetoothGattCharacteristic(
            c2sUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val s2cChar = BluetoothGattCharacteristic(
            s2cUuid,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )

        val oneMibContinuation = ByteArray(1 + 1024 * 1024).apply { this[0] = 0x01 }

        // GattServer check
        val gattServer = GattServer(
            context = context,
            bluetoothManager = bluetoothManager,
            serviceUuid = serviceUuid,
            encodedEDeviceKeyBytes = null,
            characteristicStateUuid = stateUuid,
            characteristicClient2ServerUuid = c2sUuid,
            characteristicServer2ClientUuid = s2cUuid,
            characteristicIdentUuid = null,
            characteristicL2CAPUuid = null,
        )
        val serverErrors = mutableListOf<Throwable>()
        val serverMessages = mutableListOf<ByteArray>()
        gattServer.listener = object : GattServer.Listener {
            override fun onPeerConnected() {}
            override fun onPeerDisconnected() {}
            override fun onMessageReceived(data: ByteArray) {
                serverMessages.add(data)
            }
            override fun onTransportSpecificSessionTermination() {}
            override fun onError(error: Throwable) {
                serverErrors.add(error)
            }
        }
        gattServer.onCharacteristicWriteRequest(
            device = remoteDevice,
            requestId = 1,
            characteristic = stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        repeat(16) {
            gattServer.onCharacteristicWriteRequest(
                device = remoteDevice,
                requestId = 2 + it,
                characteristic = c2sChar,
                preparedWrite = false,
                responseNeeded = false,
                offset = 0,
                value = oneMibContinuation,
            )
        }
        assertTrue(serverErrors.isEmpty())
        // 17th chunk exceeds 16 MiB -> fires error once
        gattServer.onCharacteristicWriteRequest(
            device = remoteDevice,
            requestId = 99,
            characteristic = c2sChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01, 0x02),
        )
        assertEquals(1, serverErrors.size)
        // Subsequent writes / final chunks must be inhibited after error
        gattServer.onCharacteristicWriteRequest(
            device = remoteDevice,
            requestId = 100,
            characteristic = c2sChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x00, 0x42),
        )
        assertEquals(1, serverErrors.size)
        assertTrue(serverMessages.isEmpty())

        // GattClient check
        val gattClient = GattClient(
            context = context,
            serviceUuid = serviceUuid,
            encodedEDeviceKeyBytes = null,
            characteristicStateUuid = stateUuid,
            characteristicClient2ServerUuid = c2sUuid,
            characteristicServer2ClientUuid = s2cUuid,
            characteristicIdentUuid = null,
            characteristicL2CAPUuid = null,
        )
        val clientErrors = mutableListOf<Throwable>()
        val clientMessages = mutableListOf<ByteArray>()
        gattClient.listener = object : GattClient.Listener {
            override fun onPeerConnected() {}
            override fun onPeerDisconnected() {}
            override fun onMessageReceived(data: ByteArray) {
                clientMessages.add(data)
            }
            override fun onTransportSpecificSessionTermination() {}
            override fun onError(error: Throwable) {
                clientErrors.add(error)
            }
        }
        val bluetoothGatt = remoteDevice.connectGatt(context, false, gattClient)
        s2cChar.value = oneMibContinuation
        repeat(16) {
            gattClient.onCharacteristicChanged(bluetoothGatt, s2cChar)
        }
        assertTrue(clientErrors.isEmpty())
        s2cChar.value = byteArrayOf(0x01, 0x02)
        gattClient.onCharacteristicChanged(bluetoothGatt, s2cChar)
        assertEquals(1, clientErrors.size)
        s2cChar.value = byteArrayOf(0x00, 0x42)
        gattClient.onCharacteristicChanged(bluetoothGatt, s2cChar)
        assertEquals(1, clientErrors.size)
        assertTrue(clientMessages.isEmpty())
        bluetoothGatt.close()
    }
}
