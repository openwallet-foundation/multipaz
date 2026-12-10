package com.android.identity.android.mdoc.transport

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class GattServerPeerIsolationTest {

    private data class ResponseRecord(
        val device: BluetoothDevice,
        val requestId: Int,
        val status: Int,
        val value: ByteArray?,
    )

    private class Harness {
        val context: Context = RuntimeEnvironment.getApplication()
        val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val smartwatch: BluetoothDevice = bluetoothManager.adapter.getRemoteDevice("AA:BB:CC:DD:EE:01")
        val readerA: BluetoothDevice = bluetoothManager.adapter.getRemoteDevice("F7:31:41:60:19:BD")
        val peerB: BluetoothDevice = bluetoothManager.adapter.getRemoteDevice("22:22:22:22:22:22")

        val serviceUuid: UUID = UUID.fromString("c3b5ef9d-1f79-e679-1581-ba1ec4a476aa")
        val stateUuid: UUID = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val c2sUuid: UUID = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val s2cUuid: UUID = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")
        val identUuid: UUID = UUID.fromString("00000008-a123-48ce-896b-4c76973373e6")

        val stateChar = BluetoothGattCharacteristic(
            stateUuid,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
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
        val identChar = BluetoothGattCharacteristic(
            identUuid,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        val s2cCccd = BluetoothGattDescriptor(
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"),
            BluetoothGattDescriptor.PERMISSION_WRITE,
        ).also {
            s2cChar.addDescriptor(it)
        }

        val responses = mutableListOf<ResponseRecord>()
        val messages = mutableListOf<ByteArray>()
        val errors = mutableListOf<Throwable>()
        var peerConnectedCount = 0
        var peerDisconnectedCount = 0
        var terminationCount = 0

        val server = GattServer(
            context = context,
            bluetoothManager = bluetoothManager,
            serviceUuid = serviceUuid,
            encodedEDeviceKeyBytes = ByteArray(16) { (it + 1).toByte() },
            characteristicStateUuid = stateUuid,
            characteristicClient2ServerUuid = c2sUuid,
            characteristicServer2ClientUuid = s2cUuid,
            characteristicIdentUuid = identUuid,
            characteristicL2CAPUuid = null,
        ).apply {
            setEDeviceKeyBytes(ByteArray(16) { (it + 1).toByte() })
            responseSenderForTesting = { device, requestId, status, value ->
                responses.add(ResponseRecord(device, requestId, status, value))
            }
            listener = object : GattServer.Listener {
                override fun onPeerConnected() {
                    peerConnectedCount += 1
                }

                override fun onPeerDisconnected() {
                    peerDisconnectedCount += 1
                }

                override fun onMessageReceived(data: ByteArray) {
                    messages.add(data)
                }

                override fun onTransportSpecificSessionTermination() {
                    terminationCount += 1
                }

                override fun onError(error: Throwable) {
                    errors.add(error)
                }
            }
        }
    }

    @Test
    fun preConnectedPeerMtuAndDisconnectDoNotInterfereWithReader() {
        val harness = Harness()

        harness.server.onConnectionStateChange(
            harness.smartwatch,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED,
        )
        harness.server.onMtuChanged(harness.smartwatch, 128)

        harness.server.onConnectionStateChange(
            harness.readerA,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED,
        )
        harness.server.onMtuChanged(harness.readerA, 517)

        harness.server.onCharacteristicWriteRequest(
            device = harness.readerA,
            requestId = 1,
            characteristic = harness.stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        assertEquals(1, harness.peerConnectedCount)
        assertEquals(512, harness.server.currentCharacteristicValueSizeForTesting())

        // Smartwatch changing MTU and disconnecting must leave Reader A's MTU and session intact.
        harness.server.onMtuChanged(harness.smartwatch, 64)
        harness.server.onConnectionStateChange(
            harness.smartwatch,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED,
        )
        assertEquals(512, harness.server.currentCharacteristicValueSizeForTesting())
        assertEquals(0, harness.peerDisconnectedCount)
        assertTrue(harness.errors.isEmpty())

        // Live MTU update and disconnect from Reader A take effect normally.
        harness.server.onMtuChanged(harness.readerA, 250)
        assertEquals(247, harness.server.currentCharacteristicValueSizeForTesting())

        harness.server.onConnectionStateChange(
            harness.readerA,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED,
        )
        assertEquals(1, harness.peerDisconnectedCount)
        assertTrue(harness.errors.isEmpty())
    }

    @Test
    fun postBindCrossPeerReadsWritesDescriptorsAndNotificationsAreRejected() {
        val harness = Harness()

        // Reader A reads Ident before State=0x01 and binds session.
        harness.server.onCharacteristicReadRequest(harness.readerA, 1, 0, harness.identChar)
        assertEquals(1, harness.responses.size)
        assertEquals(BluetoothGatt.GATT_SUCCESS, harness.responses[0].status)
        assertEquals(16, harness.responses[0].value?.size)

        harness.server.onCharacteristicWriteRequest(
            device = harness.readerA,
            requestId = 2,
            characteristic = harness.stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        assertEquals(1, harness.peerConnectedCount)
        harness.responses.clear()

        // Peer B attempts read, descriptor write, State=0x01, State=0x02, Client2Server, and
        // onNotificationSent(GATT_FAILURE); all must be rejected/ignored without harming Reader A.
        harness.server.onCharacteristicReadRequest(harness.peerB, 10, 0, harness.identChar)
        harness.server.onDescriptorWriteRequest(
            device = harness.peerB,
            requestId = 11,
            descriptor = harness.s2cCccd,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
        )
        harness.server.onCharacteristicWriteRequest(
            device = harness.peerB,
            requestId = 12,
            characteristic = harness.stateChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        harness.server.onCharacteristicWriteRequest(
            device = harness.peerB,
            requestId = 13,
            characteristic = harness.stateChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x02),
        )
        harness.server.onCharacteristicWriteRequest(
            device = harness.peerB,
            requestId = 14,
            characteristic = harness.c2sChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x00, 0x42),
        )
        harness.server.onNotificationSent(harness.peerB, BluetoothGatt.GATT_FAILURE)

        assertEquals(1, harness.peerConnectedCount)
        assertEquals(0, harness.terminationCount)
        assertTrue(harness.messages.isEmpty())
        assertTrue(harness.errors.isEmpty())
        assertEquals(5, harness.responses.size)
        assertTrue(harness.responses.all { it.device == harness.peerB && it.status == BluetoothGatt.GATT_FAILURE })

        // Positive control: Reader A can still send messages, and Reader A notification failure triggers onError.
        val payload = byteArrayOf(0x0A, 0x0B)
        harness.server.onCharacteristicWriteRequest(
            device = harness.readerA,
            requestId = 15,
            characteristic = harness.c2sChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x00) + payload,
        )
        assertEquals(1, harness.messages.size)
        assertArrayEquals(payload, harness.messages[0])

        harness.server.onNotificationSent(harness.readerA, BluetoothGatt.GATT_FAILURE)
        assertEquals(1, harness.errors.size)
    }

    @Test
    fun l2capAndGattMutualExclusion() {
        // Case A: L2CAP connects first -> subsequent L2CAP and all GATT activity are rejected without errors.
        val l2capHarness = Harness()
        assertTrue(l2capHarness.server.tryBindL2cap())
        assertFalse(l2capHarness.server.tryBindL2cap())

        l2capHarness.server.onCharacteristicReadRequest(l2capHarness.peerB, 1, 0, l2capHarness.identChar)
        l2capHarness.server.onDescriptorWriteRequest(
            device = l2capHarness.peerB,
            requestId = 2,
            descriptor = l2capHarness.s2cCccd,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
        )
        l2capHarness.server.onCharacteristicWriteRequest(
            device = l2capHarness.peerB,
            requestId = 3,
            characteristic = l2capHarness.stateChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        l2capHarness.server.onCharacteristicWriteRequest(
            device = l2capHarness.peerB,
            requestId = 4,
            characteristic = l2capHarness.stateChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x7F),
        )
        l2capHarness.server.onCharacteristicWriteRequest(
            device = l2capHarness.peerB,
            requestId = 5,
            characteristic = l2capHarness.c2sChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x00, 0x01),
        )
        l2capHarness.server.onNotificationSent(l2capHarness.peerB, BluetoothGatt.GATT_FAILURE)

        assertEquals(0, l2capHarness.peerConnectedCount)
        assertTrue(l2capHarness.messages.isEmpty())
        assertTrue(l2capHarness.errors.isEmpty())
        assertEquals(5, l2capHarness.responses.size)
        assertTrue(
            l2capHarness.responses.all {
                it.device == l2capHarness.peerB && it.status == BluetoothGatt.GATT_FAILURE
            }
        )

        // Case B: GATT binds first -> subsequent L2CAP accept fails to bind.
        val gattHarness = Harness()
        gattHarness.server.onCharacteristicWriteRequest(
            device = gattHarness.readerA,
            requestId = 1,
            characteristic = gattHarness.stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        assertEquals(1, gattHarness.peerConnectedCount)
        assertFalse(gattHarness.server.tryBindL2cap())
    }

    @Test
    fun secondPeerCannotRebindAfterBoundPeerDisconnects() {
        // Case A: GATT-bound Reader A disconnects -> Peer B cannot re-bind GATT or L2CAP.
        val gattHarness = Harness()
        gattHarness.server.onCharacteristicWriteRequest(
            device = gattHarness.readerA,
            requestId = 1,
            characteristic = gattHarness.stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        gattHarness.server.onConnectionStateChange(
            gattHarness.readerA,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED,
        )
        assertEquals(1, gattHarness.peerDisconnectedCount)

        gattHarness.server.onCharacteristicWriteRequest(
            device = gattHarness.peerB,
            requestId = 2,
            characteristic = gattHarness.stateChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        gattHarness.server.onCharacteristicReadRequest(gattHarness.peerB, 3, 0, gattHarness.identChar)
        gattHarness.server.onDescriptorWriteRequest(
            device = gattHarness.peerB,
            requestId = 4,
            descriptor = gattHarness.s2cCccd,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
        )
        assertFalse(gattHarness.server.tryBindL2cap())
        assertEquals(1, gattHarness.peerConnectedCount)
        assertTrue(gattHarness.errors.isEmpty())
        assertEquals(3, gattHarness.responses.size)
        assertTrue(
            gattHarness.responses.all {
                it.device == gattHarness.peerB && it.status == BluetoothGatt.GATT_FAILURE
            }
        )

        // Case B: L2CAP-bound session disconnects -> subsequent GATT State=0x01 and L2CAP binds are rejected.
        val l2capHarness = Harness()
        assertTrue(l2capHarness.server.tryBindL2cap())
        l2capHarness.server.markL2capDisconnected()

        l2capHarness.server.onCharacteristicWriteRequest(
            device = l2capHarness.peerB,
            requestId = 1,
            characteristic = l2capHarness.stateChar,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        assertFalse(l2capHarness.server.tryBindL2cap())
        assertEquals(0, l2capHarness.peerConnectedCount)
        assertEquals(1, l2capHarness.responses.size)
        assertEquals(BluetoothGatt.GATT_FAILURE, l2capHarness.responses[0].status)
    }
}
