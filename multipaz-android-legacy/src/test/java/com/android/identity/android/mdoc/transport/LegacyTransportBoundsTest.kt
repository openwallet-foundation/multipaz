package com.android.identity.android.mdoc.transport

import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.content.Context
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import com.android.identity.android.legacy.Crypto
import com.android.identity.android.mdoc.engagement.NfcEngagementHelper
import com.android.identity.android.util.IsoDepTransceiver
import com.android.identity.android.util.NfcUtil
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethod
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodNfc
import kotlinx.io.bytestring.ByteString
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.crypto.EcCurve
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.Nfc
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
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
                    val cmd = CommandApdu.decode(ByteString(data))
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

        fun emitConnected() {
            reportConnected()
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

    @Test
    fun testDataTransportForwardsListenerExceptionsToOnErrorButPropagatesAssertionError() {
        val context = RuntimeEnvironment.getApplication()
        val directExecutor = Executor { runnable -> runnable.run() }

        for (trigger in listOf<(TestDataTransport) -> Unit>(
            { it.emitMessage(byteArrayOf(0x01)) },
            { it.emitConnected() },
        )) {
            val transport = TestDataTransport(context)
            val errors = mutableListOf<Throwable>()
            transport.setListener(
                object : DataTransport.Listener {
                    override fun onConnecting() {}
                    override fun onConnected() {
                        throw IllegalStateException("boom in onConnected")
                    }
                    override fun onDisconnected() {}
                    override fun onMessageReceived() {
                        throw IllegalArgumentException("boom in onMessageReceived")
                    }
                    override fun onTransportSpecificSessionTermination() {}
                    override fun onError(error: Throwable) {
                        errors.add(error)
                    }
                },
                directExecutor,
            )
            trigger(transport)
            assertEquals(1, errors.size)
            assertTrue(errors[0] is IllegalStateException || errors[0] is IllegalArgumentException)
            transport.close()
        }

        val assertionTransport = TestDataTransport(context)
        assertionTransport.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {
                    throw AssertionError("fatal test failure")
                }
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {}
            },
            directExecutor,
        )
        assertThrows(AssertionError::class.java) {
            assertionTransport.emitMessage(byteArrayOf(0x01))
        }
        assertionTransport.close()
    }

    @Test
    fun testGattServerAndClientGuardNullAndMalformedWritesAndStateTransitions() {
        val context = RuntimeEnvironment.getApplication()
        val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val remoteDevice = bluetoothManager.adapter.getRemoteDevice("00:11:22:33:44:55")

        val serviceUuid = UUID.fromString("0000fff0-0000-1000-8000-00805f9b34fb")
        val stateUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val c2sUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val s2cUuid = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")
        val identUuid = UUID.fromString("00000008-a123-48ce-896b-4c76973373e6")
        val l2capUuid = UUID.fromString("0000000a-a123-48ce-896b-4c76973373e6")

        val stateChar = BluetoothGattCharacteristic(
            stateUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val identChar = BluetoothGattCharacteristic(
            identUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        val l2capChar = BluetoothGattCharacteristic(
            l2capUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )

        fun newServer(onConnected: () -> Unit = {}, errors: MutableList<Throwable>): GattServer =
            GattServer(
                context = context,
                bluetoothManager = bluetoothManager,
                serviceUuid = serviceUuid,
                encodedEDeviceKeyBytes = null,
                characteristicStateUuid = stateUuid,
                characteristicClient2ServerUuid = c2sUuid,
                characteristicServer2ClientUuid = s2cUuid,
                characteristicIdentUuid = identUuid,
                characteristicL2CAPUuid = l2capUuid,
            ).apply {
                listener = object : GattServer.Listener {
                    override fun onPeerConnected() = onConnected()
                    override fun onPeerDisconnected() {}
                    override fun onMessageReceived(data: ByteArray) {}
                    override fun onTransportSpecificSessionTermination() {}
                    override fun onError(error: Throwable) {
                        errors.add(error)
                    }
                }
            }

        // Null write on State -> error
        run {
            val errors = mutableListOf<Throwable>()
            val server = newServer(errors = errors)
            server.onCharacteristicWriteRequest(
                device = remoteDevice,
                requestId = 1,
                characteristic = stateChar,
                preparedWrite = false,
                responseNeeded = false,
                offset = 0,
                value = null,
            )
            assertEquals(1, errors.size)
        }

        // Non-1-byte State write -> error
        run {
            val errors = mutableListOf<Throwable>()
            val server = newServer(errors = errors)
            server.onCharacteristicWriteRequest(
                device = remoteDevice,
                requestId = 1,
                characteristic = stateChar,
                preparedWrite = false,
                responseNeeded = false,
                offset = 0,
                value = byteArrayOf(0x01, 0x02),
            )
            assertEquals(1, errors.size)
        }

        // 0x02 before connect -> error
        run {
            val errors = mutableListOf<Throwable>()
            val server = newServer(errors = errors)
            server.onCharacteristicWriteRequest(
                device = remoteDevice,
                requestId = 1,
                characteristic = stateChar,
                preparedWrite = false,
                responseNeeded = false,
                offset = 0,
                value = byteArrayOf(0x02),
            )
            assertEquals(1, errors.size)
        }

        // Duplicate 0x01 State write ignored (only one onPeerConnected)
        run {
            var connectedCount = 0
            val errors = mutableListOf<Throwable>()
            val server = newServer(onConnected = { connectedCount += 1 }, errors = errors)
            server.onCharacteristicWriteRequest(
                device = remoteDevice,
                requestId = 1,
                characteristic = stateChar,
                preparedWrite = false,
                responseNeeded = false,
                offset = 0,
                value = byteArrayOf(0x01),
            )
            server.onCharacteristicWriteRequest(
                device = remoteDevice,
                requestId = 2,
                characteristic = stateChar,
                preparedWrite = false,
                responseNeeded = false,
                offset = 0,
                value = byteArrayOf(0x01),
            )
            assertEquals(1, connectedCount)
            assertTrue(errors.isEmpty())
        }

        // GattClient null value on State / Ident / L2CAP and oversized L2CAP PSM
        fun newClient(errors: MutableList<Throwable>): GattClient =
            GattClient(
                context = context,
                serviceUuid = serviceUuid,
                encodedEDeviceKeyBytes = byteArrayOf(1, 2, 3),
                characteristicStateUuid = stateUuid,
                characteristicClient2ServerUuid = c2sUuid,
                characteristicServer2ClientUuid = s2cUuid,
                characteristicIdentUuid = identUuid,
                characteristicL2CAPUuid = l2capUuid,
            ).apply {
                listener = object : GattClient.Listener {
                    override fun onPeerConnected() {}
                    override fun onPeerDisconnected() {}
                    override fun onMessageReceived(data: ByteArray) {}
                    override fun onTransportSpecificSessionTermination() {}
                    override fun onError(error: Throwable) {
                        errors.add(error)
                    }
                }
            }

        run {
            val errors = mutableListOf<Throwable>()
            val client = newClient(errors)
            val gatt = remoteDevice.connectGatt(context, false, client)
            stateChar.value = null
            client.onCharacteristicChanged(gatt, stateChar)
            assertEquals(1, errors.size)
            gatt.close()
        }

        run {
            val errors = mutableListOf<Throwable>()
            val client = newClient(errors)
            val gatt = remoteDevice.connectGatt(context, false, client)
            identChar.value = null
            client.onCharacteristicRead(gatt, identChar, 0)
            assertEquals(1, errors.size)
            gatt.close()
        }

        // Non-null ident mismatch when identValue is still unset
        run {
            val errors = mutableListOf<Throwable>()
            val client = newClient(errors)
            val gatt = remoteDevice.connectGatt(context, false, client)
            identChar.value = byteArrayOf(0x01, 0x02)
            client.onCharacteristicRead(gatt, identChar, 0)
            assertEquals(1, errors.size)
            gatt.close()
        }

        run {
            val errors = mutableListOf<Throwable>()
            val client = newClient(errors)
            val gatt = remoteDevice.connectGatt(context, false, client)
            val identField = GattClient::class.java.getDeclaredField("identValue").apply {
                isAccessible = true
            }
            identField.set(client, byteArrayOf(0x0A, 0x0B))
            identChar.value = null
            client.onCharacteristicRead(gatt, identChar, 0)
            assertEquals(1, errors.size)
            gatt.close()
        }

        for (badPsm in listOf<ByteArray?>(
            null,
            ByteArray(0),
            ByteArray(5),
            byteArrayOf(0x00, 0x00),
            byteArrayOf(0xFF.toByte(), 0x00, 0x00, 0x01),
        )) {
            val errors = mutableListOf<Throwable>()
            val client = newClient(errors)
            val gatt = remoteDevice.connectGatt(context, false, client)
            val field = GattClient::class.java.getDeclaredField("usingL2CAP").apply {
                isAccessible = true
            }
            field.setBoolean(client, true)
            l2capChar.value = badPsm
            client.onCharacteristicRead(gatt, l2capChar, 0)
            assertEquals(1, errors.size)
            gatt.close()
        }
    }

    @Test
    fun testExtractFromDo53BoundsAndPositiveControl() {
        val context = RuntimeEnvironment.getApplication()
        val transport = DataTransportNfc(
            context = context,
            role = DataTransport.Role.MDOC,
            connectionMethod = MdocConnectionMethodNfc(0xffff, 0x10000),
            options = DataTransportOptions.Builder().build(),
        )

        // Positive control
        assertArrayEquals(
            byteArrayOf(0x11, 0x22, 0x33),
            transport.extractFromDo53(byteArrayOf(0x53, 0x03, 0x11, 0x22, 0x33)),
        )
        assertArrayEquals(
            byteArrayOf(0x44),
            transport.extractFromDo53(byteArrayOf(0x53, 0x81.toByte(), 0x01, 0x44)),
        )

        // Truncated BER-TLV lengths must return null cleanly (no ArrayIndexOutOfBoundsException)
        assertNull(transport.extractFromDo53(byteArrayOf(0x53, 0x81.toByte())))
        assertNull(transport.extractFromDo53(byteArrayOf(0x53, 0x82.toByte(), 0x01)))
        assertNull(transport.extractFromDo53(byteArrayOf(0x53, 0x83.toByte(), 0x01, 0x02)))
        transport.close()
    }

    @Test
    fun testL2capReadFromInputStreamPrematureEofReportsError() {
        val context = RuntimeEnvironment.getApplication()

        // Positive control (valid 3-byte frame then clean EOF)
        val validFrame = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x00, 0x00, 0x00, 0x03, 0x0A, 0x0B, 0x0C))
        }.toByteArray()

        // Truncated frame: declares 10 bytes, stream ends after 2 bytes
        val truncatedFrame = byteArrayOf(0x00, 0x00, 0x00, 0x0A, 0x01, 0x02)

        run {
            val serverMessages = mutableListOf<ByteArray>()
            val serverErrors = mutableListOf<Throwable>()
            var disconnected = false
            val server = L2CAPServer(
                object : L2CAPServer.Listener {
                    override fun onPeerConnected() {}
                    override fun onPeerDisconnected() {
                        disconnected = true
                    }
                    override fun onMessageReceived(data: ByteArray) {
                        serverMessages.add(data)
                    }
                    override fun onError(error: Throwable) {
                        serverErrors.add(error)
                    }
                }
            )
            server.readFromInputStream(ByteArrayInputStream(validFrame))
            assertEquals(1, serverMessages.size)
            assertArrayEquals(byteArrayOf(0x0A, 0x0B, 0x0C), serverMessages[0])
            assertTrue(disconnected)
            assertTrue(serverErrors.isEmpty())

            server.readFromInputStream(ByteArrayInputStream(truncatedFrame))
            assertEquals(1, serverErrors.size)
            assertTrue(serverErrors[0] is IllegalStateException)
        }

        run {
            val clientMessages = mutableListOf<ByteArray>()
            val clientErrors = mutableListOf<Throwable>()
            var disconnected = false
            val client = L2CAPClient(
                context,
                object : L2CAPClient.Listener {
                    override fun onPeerConnected() {}
                    override fun onPeerDisconnected() {
                        disconnected = true
                    }
                    override fun onMessageReceived(data: ByteArray) {
                        clientMessages.add(data)
                    }
                    override fun onError(error: Throwable) {
                        clientErrors.add(error)
                    }
                },
            )
            client.readFromInputStream(ByteArrayInputStream(validFrame))
            assertEquals(1, clientMessages.size)
            assertArrayEquals(byteArrayOf(0x0A, 0x0B, 0x0C), clientMessages[0])
            assertTrue(disconnected)
            assertTrue(clientErrors.isEmpty())

            client.readFromInputStream(ByteArrayInputStream(truncatedFrame))
            assertEquals(1, clientErrors.size)
            assertTrue(clientErrors[0] is IllegalStateException)
        }
    }

    @Test
    fun testWifiAwareFromNdefRecordBoundsAndNfcEngagementMalformedCarrier() {
        val context = RuntimeEnvironment.getApplication()

        // Positive control for DataTransportWifiAware.fromNdefRecord
        val passphrase = "secret".toByteArray(Charsets.UTF_8)
        val validWifiAwarePayload = byteArrayOf((1 + passphrase.size).toByte(), 0x03) + passphrase
        val validRecord = NdefRecord(
            NdefRecord.TNF_MIME_MEDIA,
            "application/vnd.wfa.nan".toByteArray(),
            "W".toByteArray(),
            validWifiAwarePayload,
        )
        val parsed = DataTransportWifiAware.fromNdefRecord(validRecord, true)
        assertNotNull(parsed)
        assertEquals("secret", parsed!!.passphraseInfoPassphrase)

        // Truncated LTV payloads must return null cleanly without BufferUnderflowException
        for (badPayload in listOf(
            byteArrayOf(0x05, 0x03, 0x41),
            byteArrayOf(0x80.toByte(), 0x03),
            byteArrayOf(0x01),
        )) {
            val badRecord = NdefRecord(
                NdefRecord.TNF_MIME_MEDIA,
                "application/vnd.wfa.nan".toByteArray(),
                "W".toByteArray(),
                badPayload,
            )
            assertNull(DataTransportWifiAware.fromNdefRecord(badRecord, true))
        }

        // NfcEngagementHelper must handle malformed carrier record in Handover Request cleanly
        val directExecutor = Executor { runnable -> runnable.run() }
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val helper = NfcEngagementHelper.Builder(
            context,
            eDeviceKey,
            DataTransportOptions.Builder().build(),
            object : NfcEngagementHelper.Listener {
                override fun onTwoWayEngagementDetected() {}
                override fun onHandoverSelectMessageSent() {}
                override fun onDeviceConnecting() {}
                override fun onDeviceConnected(transport: DataTransport) {}
                override fun onError(error: Throwable) {}
            },
            directExecutor,
        )
            .useNegotiatedHandover()
            .build()
        helper.testingDoNotStartTransports()

        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(
                NfcUtil.createApduApplicationSelect(NfcUtil.AID_FOR_TYPE_4_TAG_NDEF_APPLICATION)
            ),
        )
        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(NfcUtil.createApduSelectFile(NfcUtil.NDEF_FILE_ID)),
        )
        val serviceSelect = NfcUtil.createNdefMessageServiceSelect("urn:nfc:sn:handover")
        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(
                NfcUtil.createApduUpdateBinary(
                    0,
                    byteArrayOf((serviceSelect.size ushr 8).toByte(), (serviceSelect.size and 0xff).toByte()) +
                        serviceSelect,
                )
            ),
        )

        val malformedHrNdef = NdefMessage(
            arrayOf(
                NdefRecord(NdefRecord.TNF_WELL_KNOWN, "Hr".toByteArray(), null, byteArrayOf(0x15)),
                NdefRecord(
                    NdefRecord.TNF_MIME_MEDIA,
                    "application/vnd.android.ic.dmr".toByteArray(),
                    "1".toByteArray(),
                    byteArrayOf(0xFF.toByte()),
                ),
            )
        ).toByteArray()
        val response = helper.nfcProcessCommandApdu(
            NfcUtil.createApduUpdateBinary(
                0,
                byteArrayOf((malformedHrNdef.size ushr 8).toByte(), (malformedHrNdef.size and 0xff).toByte()) +
                    malformedHrNdef,
            )
        )
        assertArrayEquals(NfcUtil.STATUS_WORD_WRONG_PARAMETERS, response)
        helper.close()
    }

    @Test
    fun testGattServerReadRequestGuardsAndNfcEnvelopeLeBounds() {
        val context = RuntimeEnvironment.getApplication()
        val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val remoteDevice = bluetoothManager.adapter.getRemoteDevice("00:11:22:33:44:55")

        val serviceUuid = UUID.fromString("0000fff0-0000-1000-8000-00805f9b34fb")
        val stateUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val c2sUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val s2cUuid = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")
        val identUuid = UUID.fromString("00000008-a123-48ce-896b-4c76973373e6")
        val l2capUuid = UUID.fromString("0000000a-a123-48ce-896b-4c76973373e6")

        val identChar = BluetoothGattCharacteristic(
            identUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        val l2capChar = BluetoothGattCharacteristic(
            l2capUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )

        val gattErrors = mutableListOf<Throwable>()
        val server = GattServer(
            context = context,
            bluetoothManager = bluetoothManager,
            serviceUuid = serviceUuid,
            encodedEDeviceKeyBytes = null,
            characteristicStateUuid = stateUuid,
            characteristicClient2ServerUuid = c2sUuid,
            characteristicServer2ClientUuid = s2cUuid,
            characteristicIdentUuid = identUuid,
            characteristicL2CAPUuid = l2capUuid,
        ).apply {
            listener = object : GattServer.Listener {
                override fun onPeerConnected() {}
                override fun onPeerDisconnected() {}
                override fun onMessageReceived(data: ByteArray) {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    gattErrors.add(error)
                }
            }
        }

        // With gattServer == null, ident and L2CAP read requests must not throw NPE
        server.onCharacteristicReadRequest(remoteDevice, 1, 0, identChar)
        server.onCharacteristicReadRequest(remoteDevice, 2, 0, l2capChar)
        assertTrue(gattErrors.isEmpty())

        // With inhibitCallbacks == true, callbacks must remain suppressed
        val inhibitField = GattServer::class.java.getDeclaredField("inhibitCallbacks").apply {
            isAccessible = true
        }
        inhibitField.setBoolean(server, true)
        server.onCharacteristicReadRequest(remoteDevice, 3, 0, identChar)
        assertTrue(gattErrors.isEmpty())

        // DataTransportNfc.handleEnvelope: final ENVELOPE without Le (le == 0) must be rejected
        val directExecutor = Executor { runnable -> runnable.run() }
        run {
            val nfcTransport = DataTransportNfc(
                context = context,
                role = DataTransport.Role.MDOC,
                connectionMethod = MdocConnectionMethodNfc(0xffff, 0x10000),
                options = DataTransportOptions.Builder().build(),
            )
            val errors = mutableListOf<Throwable>()
            nfcTransport.setListener(
                object : DataTransport.Listener {
                    override fun onConnecting() {}
                    override fun onConnected() {}
                    override fun onDisconnected() {}
                    override fun onMessageReceived() {}
                    override fun onTransportSpecificSessionTermination() {}
                    override fun onError(error: Throwable) {
                        errors.add(error)
                    }
                },
                directExecutor,
            )

            val missingLeApdu = byteArrayOf(
                0x00,
                0xC3.toByte(),
                0x00,
                0x00,
                0x04,
                0x53,
                0x02,
                0xAA.toByte(),
                0xBB.toByte(),
            )
            val sw = nfcTransport.handleEnvelope(missingLeApdu)
            assertArrayEquals(NfcUtil.STATUS_WORD_WRONG_LENGTH, sw)
            assertEquals(1, errors.size)
            assertEquals(-1, nfcTransport.listenerLeReceived)
            assertNull(nfcTransport.getMessage())
            nfcTransport.close()
        }

        // Positive control: final ENVELOPE with trailing Le=0x00 (le == 256)
        run {
            val nfcTransport = DataTransportNfc(
                context = context,
                role = DataTransport.Role.MDOC,
                connectionMethod = MdocConnectionMethodNfc(0xffff, 0x10000),
                options = DataTransportOptions.Builder().build(),
            )
            val errors = mutableListOf<Throwable>()
            var receivedCount = 0
            nfcTransport.setListener(
                object : DataTransport.Listener {
                    override fun onConnecting() {}
                    override fun onConnected() {}
                    override fun onDisconnected() {}
                    override fun onMessageReceived() {
                        receivedCount += 1
                    }
                    override fun onTransportSpecificSessionTermination() {}
                    override fun onError(error: Throwable) {
                        errors.add(error)
                    }
                },
                directExecutor,
            )

            val validLeApdu = byteArrayOf(
                0x00,
                0xC3.toByte(),
                0x00,
                0x00,
                0x04,
                0x53,
                0x02,
                0xAA.toByte(),
                0xBB.toByte(),
                0x00,
            )
            val sw = nfcTransport.handleEnvelope(validLeApdu)
            assertNull(sw)
            assertTrue(errors.isEmpty())
            assertEquals(256, nfcTransport.listenerLeReceived)
            assertEquals(1, receivedCount)
            assertArrayEquals(byteArrayOf(0xAA.toByte(), 0xBB.toByte()), nfcTransport.getMessage())
            nfcTransport.close()
        }
    }
}

