package org.multipaz.mdoc.transport

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration

@OptIn(ExperimentalCoroutinesApi::class)
class BluetoothExceptionsTest {
    private val testUuid = UUID.fromString("00001234-0000-1000-8000-00805f9b34fb")
    private val senderKey = Cbor.encode(Tagged(24, Bstr(ByteString(1, 2, 3, 4))))

    @Test
    fun exceptionsExtendMdocTransportExceptionAndPreserveConstructors() {
        val cause = IllegalStateException("root cause")

        assertIs<MdocTransportException>(BluetoothNotEnabledException())
        assertEquals("off", BluetoothNotEnabledException("off").message)
        val notEnabledWithCause = BluetoothNotEnabledException("off", cause)
        assertEquals("off", notEnabledWithCause.message)
        assertSame(cause, notEnabledWithCause.cause)
        assertSame(cause, BluetoothNotEnabledException(cause).cause)

        assertIs<MdocTransportException>(BluetoothPermissionException())
        assertEquals("denied", BluetoothPermissionException("denied").message)
        val permWithCause = BluetoothPermissionException("denied", cause)
        assertEquals("denied", permWithCause.message)
        assertSame(cause, permWithCause.cause)
        assertSame(cause, BluetoothPermissionException(cause).cause)
    }

    @Test
    fun peripheralTransportsPropagateBluetoothExceptionsUnwrapped() = runTest {
        for (error in listOf(
            BluetoothNotEnabledException("Bluetooth off"),
            BluetoothPermissionException("No permission"),
        )) {
            val halMdocAdv = RecordingBlePeripheralHal(powerOnError = error)
            val peripheralMdocAdv = BleTransportPeripheralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(),
                peripheralManager = BlePeripheralManagerImpl(halMdocAdv),
                uuid = testUuid,
            )
            val thrownAdv = assertFailsWith<MdocTransportException> {
                peripheralMdocAdv.advertise()
            }
            assertEquals(error::class, thrownAdv::class)
            assertEquals(error.message, thrownAdv.message)
            assertEquals(MdocTransport.State.FAILED, peripheralMdocAdv.state.value)
            assertEquals(1, halMdocAdv.closeCalls)

            val halMdocOpen = RecordingBlePeripheralHal(powerOnError = error)
            val peripheralMdocOpen = BleTransportPeripheralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(),
                peripheralManager = BlePeripheralManagerImpl(halMdocOpen),
                uuid = testUuid,
            )
            val thrownOpen = assertFailsWith<MdocTransportException> {
                peripheralMdocOpen.open(senderKey)
            }
            assertEquals(error::class, thrownOpen::class)
            assertEquals(error.message, thrownOpen.message)
            assertEquals(MdocTransport.State.FAILED, peripheralMdocOpen.state.value)
            assertEquals(1, halMdocOpen.closeCalls)

            val halReaderAdv = RecordingBlePeripheralHal(powerOnError = error)
            val centralReaderAdv = BleTransportCentralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(),
                peripheralManager = BlePeripheralManagerImpl(halReaderAdv),
                uuid = testUuid,
            )
            val thrownReaderAdv = assertFailsWith<MdocTransportException> {
                centralReaderAdv.advertise()
            }
            assertEquals(error::class, thrownReaderAdv::class)
            assertEquals(error.message, thrownReaderAdv.message)
            assertEquals(MdocTransport.State.FAILED, centralReaderAdv.state.value)
            assertEquals(1, halReaderAdv.closeCalls)

            val halReaderOpen = RecordingBlePeripheralHal(powerOnError = error)
            val centralReaderOpen = BleTransportCentralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(),
                peripheralManager = BlePeripheralManagerImpl(halReaderOpen),
                uuid = testUuid,
            )
            val thrownReaderOpen = assertFailsWith<MdocTransportException> {
                centralReaderOpen.open(senderKey)
            }
            assertEquals(error::class, thrownReaderOpen::class)
            assertEquals(error.message, thrownReaderOpen.message)
            assertEquals(MdocTransport.State.FAILED, centralReaderOpen.state.value)
            assertEquals(1, halReaderOpen.closeCalls)
        }
    }

    @Test
    fun centralTransportsPropagatePowerOnErrorsWithoutScanning() = runTest {
        for (error in listOf(
            BluetoothNotEnabledException("Bluetooth off"),
            BluetoothPermissionException("No permission"),
        )) {
            val halMdoc = RecordingBleCentralHal(powerOnError = error)
            val centralMdoc = BleTransportCentralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(),
                centralManager = BleCentralManagerImpl(halMdoc, postScanDelay = Duration.ZERO),
                uuid = testUuid,
                psm = null,
            )
            val thrownCentralMdoc = assertFailsWith<MdocTransportException> {
                centralMdoc.open(senderKey)
            }
            assertEquals(error::class, thrownCentralMdoc::class)
            assertEquals(error.message, thrownCentralMdoc.message)
            assertEquals(0, halMdoc.startScanCalls)
            assertEquals(MdocTransport.State.FAILED, centralMdoc.state.value)
            assertEquals(1, halMdoc.closeCalls)

            val halReader = RecordingBleCentralHal(powerOnError = error)
            val peripheralReader = BleTransportPeripheralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(),
                centralManager = BleCentralManagerImpl(halReader, postScanDelay = Duration.ZERO),
                uuid = testUuid,
                psm = null,
            )
            val thrownPeripheralReader = assertFailsWith<MdocTransportException> {
                peripheralReader.open(senderKey)
            }
            assertEquals(error::class, thrownPeripheralReader::class)
            assertEquals(error.message, thrownPeripheralReader.message)
            assertEquals(0, halReader.startScanCalls)
            assertEquals(MdocTransport.State.FAILED, peripheralReader.state.value)
            assertEquals(1, halReader.closeCalls)
        }
    }

    @Test
    fun scanFailureWithBluetoothExceptionDoesNotRetryAndStopScanErrorDoesNotMaskIt() = runTest {
        val permError = BluetoothPermissionException("No BLUETOOTH_SCAN")
        val hal = RecordingBleCentralHal(
            scanError = permError,
            stopScanError = IllegalStateException("stopScan failed without permission"),
        )
        val manager = BleCentralManagerImpl(
            hal = hal,
            maxScanFailureRetries = 10,
            scanFailureRetryDelay = Duration.ZERO,
            postScanDelay = Duration.ZERO,
        )
        val transport = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            centralManager = manager,
            uuid = testUuid,
            psm = null,
        )

        val thrown = assertFailsWith<BluetoothPermissionException> {
            transport.open(senderKey)
        }
        assertEquals(permError.message, thrown.message)
        assertEquals(1, hal.startScanCalls)
        assertEquals(0, manager.numScanRestarts)
        assertEquals(MdocTransport.State.FAILED, transport.state.value)
        assertEquals(1, hal.closeCalls)
    }

    @Test
    fun genericPowerOnErrorStillWrapsInMdocTransportException() = runTest {
        val root = IllegalStateException("Generic adapter failure")
        val hal = RecordingBleCentralHal(powerOnError = root)
        val transport = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            centralManager = BleCentralManagerImpl(hal, postScanDelay = Duration.ZERO),
            uuid = testUuid,
            psm = null,
        )

        val thrown = assertFailsWith<MdocTransportException> {
            transport.open(senderKey)
        }
        assertEquals(MdocTransportException::class, thrown::class)
        assertIs<IllegalStateException>(thrown.cause)
        assertEquals(root.message, thrown.cause?.message)
    }

    @Test
    fun genericScanFailureStillRetriesUpToLimit() = runTest {
        val hal = RecordingBleCentralHal(scanError = IllegalStateException("transient scan error"))
        val manager = BleCentralManagerImpl(
            hal = hal,
            maxScanFailureRetries = 2,
            scanFailureRetryDelay = Duration.ZERO,
            postScanDelay = Duration.ZERO,
        )
        val transport = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            centralManager = manager,
            uuid = testUuid,
            psm = null,
        )

        assertFailsWith<MdocTransportException> {
            transport.open(senderKey)
        }
        assertEquals(3, hal.startScanCalls)
        assertEquals(2, manager.numScanRestarts)
    }

    @Test
    fun l2capConnectFailureWithBluetoothExceptionDoesNotRetry() = runTest {
        val notEnabled = BluetoothNotEnabledException("Bluetooth off")
        val hal = RecordingBleCentralHal(l2capError = notEnabled)
        val manager = BleCentralManagerImpl(
            hal = hal,
            maxL2capConnectRetries = 10,
            l2capRetryInitialDelay = Duration.ZERO,
            postScanDelay = Duration.ZERO,
        )
        val transport = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            centralManager = manager,
            uuid = testUuid,
            psm = 128,
        )

        val thrown = assertFailsWith<BluetoothNotEnabledException> {
            transport.open(senderKey)
        }
        assertEquals(notEnabled.message, thrown.message)
        assertEquals(1, hal.connectL2capCalls)
        assertEquals(0, manager.numL2capConnectRetries)
        assertEquals(MdocTransport.State.FAILED, transport.state.value)
    }

    @Test
    fun gattHandshakeBluetoothPermissionErrorsFailWithoutRetrying() = runTest {
        val permError = BluetoothPermissionException("No BLUETOOTH_CONNECT")

        val stages = listOf(
            "mtu" to RecordingBleCentralHal(mtuError = permError),
            "discoverServices" to RecordingBleCentralHal(discoverServicesError = permError),
            "discoverCharacteristics" to RecordingBleCentralHal(discoverCharacteristicsError = permError),
            "readCharacteristic" to RecordingBleCentralHal(readCharacteristicError = permError, hasL2capChar = true),
            "enableNotifications" to RecordingBleCentralHal(enableNotificationsError = permError),
            "writeCharacteristic" to RecordingBleCentralHal(writeCharacteristicError = permError),
        )
        for ((stage, hal) in stages) {
            val manager = BleCentralManagerImpl(
                hal = hal,
                maxDiscoverServicesRetries = 10,
                discoverServicesRetryDelay = Duration.ZERO,
                postScanDelay = Duration.ZERO,
            )
            val transport = BleTransportPeripheralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(bleUseL2CAP = stage == "readCharacteristic"),
                centralManager = manager,
                uuid = testUuid,
                psm = null,
            )
            val thrown = assertFailsWith<BluetoothPermissionException>(
                message = "Expected BluetoothPermissionException at stage $stage",
            ) {
                transport.open(senderKey)
            }
            assertEquals(permError.message, thrown.message, "Stage $stage")
            assertEquals(0, manager.numMtuRequestRetries, "Stage $stage")
            assertEquals(0, manager.numServiceDiscoveryRetries, "Stage $stage")
            assertEquals(0, manager.numCharacteristicDiscoveryRetries, "Stage $stage")
            assertEquals(0, manager.numCharacteristicReadRetries, "Stage $stage")
            assertEquals(0, manager.numDescriptorWriteRetries, "Stage $stage")
            assertEquals(MdocTransport.State.FAILED, transport.state.value, "Stage $stage")
            assertTrue(hal.closeCalls >= 1, "Stage $stage")
        }
    }

    private class RecordingBlePeripheralHal(
        private val powerOnError: Throwable? = null,
    ) : BlePeripheralHal {
        private lateinit var callback: BlePeripheralHal.Callback
        var closeCalls = 0

        override fun setCallback(callback: BlePeripheralHal.Callback) {
            this.callback = callback
        }

        override fun waitForPowerOn() {
            callback.onPowerOn(powerOnError)
        }

        override fun publishL2capChannel() {
            callback.onL2capPublished(null, null)
        }

        override fun closeL2capServer() {}

        override fun setupGattServerAndAddService(
            serviceUuid: UUID,
            stateCharacteristicUuid: UUID,
            client2ServerCharacteristicUuid: UUID,
            server2ClientCharacteristicUuid: UUID,
            identCharacteristicUuid: UUID?,
            l2capCharacteristicUuid: UUID?,
            encodedL2capPsm: ByteString?,
        ) {
            callback.onServiceAdded(null)
        }

        override fun startAdvertising(serviceUuid: UUID) {
            callback.onAdvertisingStarted(null)
        }

        override fun stopAdvertising() {}
        override fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteString) {}
        override fun notifyCharacteristicChanged(uuid: UUID, value: ByteString) {}
        override fun close() {
            closeCalls++
        }
    }

    private class RecordingBleCentralHal(
        private val powerOnError: Throwable? = null,
        private val scanError: Throwable? = null,
        private val stopScanError: Exception? = null,
        private val l2capError: Throwable? = null,
        private val mtuError: Throwable? = null,
        private val discoverServicesError: Throwable? = null,
        private val discoverCharacteristicsError: Throwable? = null,
        private val readCharacteristicError: Throwable? = null,
        private val enableNotificationsError: Throwable? = null,
        private val writeCharacteristicError: Throwable? = null,
        private val hasL2capChar: Boolean = false,
    ) : BleCentralHal {
        private lateinit var callback: BleCentralHal.Callback
        override var isConnected: Boolean = false
        var startScanCalls = 0
        var connectL2capCalls = 0
        var closeCalls = 0

        override fun setCallback(callback: BleCentralHal.Callback) {
            this.callback = callback
        }

        override fun waitForPowerOn() {
            callback.onPowerOn(powerOnError)
        }

        override fun startScan(serviceUuid: UUID) {
            startScanCalls++
            if (scanError != null) {
                callback.onScanFailed(scanError)
            } else {
                callback.onPeripheralDiscovered()
            }
        }

        override fun stopScan() {
            stopScanError?.let { throw it }
        }

        override fun onScanStoppedAfterDiscovery() {}

        override fun connectToPeripheral() {
            isConnected = true
            callback.onConnected()
        }

        override fun requestMtu(mtu: Int) {
            callback.onMtuChanged(mtu, mtuError)
        }

        override fun discoverServices(serviceUuid: UUID) {
            callback.onServicesDiscovered(discoverServicesError == null, discoverServicesError)
        }

        override fun discoverCharacteristics(
            stateCharacteristicUuid: UUID,
            client2ServerCharacteristicUuid: UUID,
            server2ClientCharacteristicUuid: UUID,
            identCharacteristicUuid: UUID?,
            l2capCharacteristicUuid: UUID?,
        ) {
            callback.onCharacteristicsDiscovered(
                maxWriteSize = null,
                hasL2capCharacteristic = hasL2capChar,
                error = discoverCharacteristicsError,
                hasIdentCharacteristic = false,
            )
        }

        override fun readCharacteristic(uuid: UUID) {
            callback.onCharacteristicRead(uuid, null, readCharacteristicError)
        }

        override fun enableNotifications(characteristicUuid: UUID) {
            callback.onDescriptorWrite(characteristicUuid, enableNotificationsError)
        }

        override fun writeCharacteristic(uuid: UUID, value: ByteString) {
            callback.onCharacteristicWrite(uuid, writeCharacteristicError)
        }

        override fun connectL2cap(psm: Int) {
            connectL2capCalls++
            callback.onL2capConnected(null, l2capError)
        }

        override fun closeConnectedL2capAttempt() {}

        override fun close() {
            closeCalls++
        }
    }
}
