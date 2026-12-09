package org.multipaz.mdoc.transport

import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import org.multipaz.util.UUID
import org.multipaz.util.fromJavaUuid
import java.util.UUID as JavaUuid
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BleCentralAndroidGattCallbackTest {

    private class FakeCharacteristic(
        private val charUuid: JavaUuid,
        private val charValue: ByteArray?,
    ) : BluetoothGattCharacteristic(charUuid, PROPERTY_READ, PERMISSION_READ) {
        override fun getUuid(): JavaUuid = charUuid

        @Deprecated("Deprecated in Java")
        override fun getValue(): ByteArray? = charValue
    }

    private class FakeDescriptor(
        private val descUuid: JavaUuid,
        private val parentChar: BluetoothGattCharacteristic?,
    ) : BluetoothGattDescriptor(descUuid, PERMISSION_READ) {
        override fun getUuid(): JavaUuid = descUuid

        override fun getCharacteristic(): BluetoothGattCharacteristic? = parentChar
    }

    private class RecordingCallback : BleCentralHal.Callback {
        val readEvents = mutableListOf<Triple<UUID, ByteArray?, Throwable?>>()
        val changedEvents = mutableListOf<Pair<UUID, ByteArray>>()
        val writeEvents = mutableListOf<Pair<UUID, Throwable?>>()
        val descriptorWriteEvents = mutableListOf<Pair<UUID, Throwable?>>()
        val errors = mutableListOf<Throwable>()

        override fun onPowerOn(error: Throwable?) {}
        override fun onPeripheralDiscovered() {}
        override fun onScanFailed(error: Throwable) {}
        override fun onConnected() {}
        override fun onDisconnected() {}
        override fun onMtuChanged(mtu: Int, error: Throwable?) {}
        override fun onServicesDiscovered(hasTargetService: Boolean, error: Throwable?) {}

        override fun onCharacteristicsDiscovered(
            maxWriteSize: Int?,
            hasL2capCharacteristic: Boolean,
            error: Throwable?,
            hasIdentCharacteristic: Boolean,
        ) {}

        override fun onCharacteristicRead(uuid: UUID, value: ByteArray?, error: Throwable?) {
            readEvents.add(Triple(uuid, value, error))
        }

        override fun onCharacteristicWrite(uuid: UUID, error: Throwable?) {
            writeEvents.add(uuid to error)
        }

        override fun onDescriptorWrite(characteristicUuid: UUID, error: Throwable?) {
            descriptorWriteEvents.add(characteristicUuid to error)
        }

        override fun onCharacteristicChanged(uuid: UUID, value: ByteArray) {
            changedEvents.add(uuid to value)
        }

        override fun onL2capConnected(channel: BleL2capChannel?, error: Throwable?) {}

        override fun onError(error: Throwable) {
            errors.add(error)
        }
    }

    private fun newGattCallback(recording: RecordingCallback): AndroidBleCentralGattCallback =
        AndroidBleCentralGattCallback(
            getCallback = { recording },
            getGatt = { null },
            clearGatt = {},
            getTargetServiceUuid = { null },
            onServiceFound = {},
            setNeedsGattCacheRefresh = {},
        )

    @Suppress("DEPRECATION")
    @Test
    fun deprecatedOnCharacteristicReadGuardsNullsAndPreservesNullValue() {
        val javaUuid = JavaUuid.fromString("00000008-a123-48ce-896b-4c76973373e6")
        val multipazUuid = UUID.fromJavaUuid(javaUuid)
        val recording = RecordingCallback()
        val gattCallback = newGattCallback(recording)

        // Read failure with null characteristic.value -> error propagated, value null
        gattCallback.onCharacteristicRead(
            null,
            FakeCharacteristic(javaUuid, null),
            BluetoothGatt.GATT_FAILURE,
        )
        assertEquals(1, recording.readEvents.size)
        assertEquals(multipazUuid, recording.readEvents[0].first)
        assertNull(recording.readEvents[0].second)
        assertNotNull(recording.readEvents[0].third)

        // GATT_SUCCESS with null characteristic.value -> preserves null (does not coerce to empty array)
        gattCallback.onCharacteristicRead(
            null,
            FakeCharacteristic(javaUuid, null),
            BluetoothGatt.GATT_SUCCESS,
        )
        assertEquals(2, recording.readEvents.size)
        assertEquals(multipazUuid, recording.readEvents[1].first)
        assertNull(recording.readEvents[1].second)
        assertNull(recording.readEvents[1].third)

        // Positive control: non-null value delivered cleanly
        gattCallback.onCharacteristicRead(
            null,
            FakeCharacteristic(javaUuid, byteArrayOf(0x01, 0x02)),
            BluetoothGatt.GATT_SUCCESS,
        )
        assertEquals(3, recording.readEvents.size)
        assertEquals(multipazUuid, recording.readEvents[2].first)
        assertContentEquals(byteArrayOf(0x01, 0x02), recording.readEvents[2].second)
        assertNull(recording.readEvents[2].third)

        // Null characteristic -> ignored safely without throwing NPE
        gattCallback.onCharacteristicRead(null, null, BluetoothGatt.GATT_SUCCESS)
        assertEquals(3, recording.readEvents.size)
        assertTrue(recording.errors.isEmpty())
    }

    @Suppress("DEPRECATION")
    @Test
    fun deprecatedOnCharacteristicChangedAndWriteCallbacksGuardNulls() {
        val javaUuid = JavaUuid.fromString("00000003-a123-48ce-896b-4c76973373e6")
        val descUuid = JavaUuid.fromString("00002902-0000-1000-8000-00805f9b34fb")
        val multipazUuid = UUID.fromJavaUuid(javaUuid)
        val recording = RecordingCallback()
        val gattCallback = newGattCallback(recording)

        // Notification with null characteristic.value -> coalesced to empty ByteArray
        gattCallback.onCharacteristicChanged(null, FakeCharacteristic(javaUuid, null))
        assertEquals(1, recording.changedEvents.size)
        assertEquals(multipazUuid, recording.changedEvents[0].first)
        assertContentEquals(ByteArray(0), recording.changedEvents[0].second)

        // Positive control: non-null notification delivered cleanly
        gattCallback.onCharacteristicChanged(null, FakeCharacteristic(javaUuid, byteArrayOf(0x02)))
        assertEquals(2, recording.changedEvents.size)
        assertEquals(multipazUuid, recording.changedEvents[1].first)
        assertContentEquals(byteArrayOf(0x02), recording.changedEvents[1].second)

        // Null characteristic in onCharacteristicChanged -> ignored safely
        gattCallback.onCharacteristicChanged(null, null)
        assertEquals(2, recording.changedEvents.size)

        // Null characteristic/descriptor in onCharacteristicWrite and onDescriptorWrite -> ignored safely
        gattCallback.onCharacteristicWrite(null, null, BluetoothGatt.GATT_SUCCESS)
        assertTrue(recording.writeEvents.isEmpty())

        gattCallback.onDescriptorWrite(null, null, BluetoothGatt.GATT_SUCCESS)
        gattCallback.onDescriptorWrite(null, FakeDescriptor(descUuid, null), BluetoothGatt.GATT_SUCCESS)
        assertTrue(recording.descriptorWriteEvents.isEmpty())
        assertTrue(recording.errors.isEmpty())
    }
}
