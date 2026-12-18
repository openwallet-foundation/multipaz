package org.multipaz.mdoc.transport

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothSocket
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.Build
import android.os.ParcelUuid
import androidx.annotation.RequiresApi
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.context.applicationContext
import org.multipaz.mdoc.connectionmethod.BleAddressType
import org.multipaz.mdoc.connectionmethod.BlePeripheralAddress
import org.multipaz.util.Logger
import org.multipaz.util.UUID
import org.multipaz.util.fromJavaUuid
import org.multipaz.util.toJavaUuid
import org.multipaz.util.withUnsafeByteArray
import kotlin.time.Duration.Companion.seconds

internal val androidL2capDeferredCloseCoordinator = DeferredCloseCoordinator(
    tag = "BleHalAndroid",
    delayDuration = 2.seconds,
    scope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
)

internal fun createBleCentralManagerAndroid(): BleCentralManager =
    BleCentralManagerImpl(
        hal = BleCentralHalAndroid(),
    )

internal class BluetoothSocketL2capChannel(
    val socket: BluetoothSocket
) : BleL2capChannel {
    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int =
        withContext(Dispatchers.IO) {
            socket.inputStream.read(buffer, offset, length)
        }

    override suspend fun write(data: ByteString) =
        withContext(Dispatchers.IO) {
            data.withUnsafeByteArray {
                socket.outputStream.write(it)
            }
            socket.outputStream.flush()
        }

    override fun close() {
        try {
            socket.close()
        } catch (_: Exception) {
        }
    }
}

internal class AndroidBleCentralGattCallback(
    private val getCallback: () -> BleCentralHal.Callback,
    private val getGatt: () -> BluetoothGatt?,
    private val clearGatt: () -> Unit,
    private val getTargetServiceUuid: () -> UUID?,
    private val onServiceFound: (BluetoothGattService?) -> Unit,
    private val setNeedsGattCacheRefresh: (Boolean) -> Unit,
) : BluetoothGattCallback() {
    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
        Logger.d(TAG, "onConnectionStateChange: status=$status newState=$newState")
        if (gatt !== getGatt()) {
            Logger.d(TAG, "Ignoring onConnectionStateChange for stale BluetoothGatt instance")
            return
        }
        when (newState) {
            BluetoothProfile.STATE_CONNECTED -> {
                try {
                    gatt.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH)
                } catch (e: SecurityException) {
                    getCallback().onError(
                        BluetoothPermissionException(
                            "Missing Bluetooth permission to configure GATT connection priority",
                            e,
                        )
                    )
                    return
                }
                getCallback().onConnected()
            }
            BluetoothProfile.STATE_DISCONNECTED -> {
                // Immediately clear and close the disconnected BluetoothGatt instance.
                // On Android, when a connection attempt fails (e.g. status=147), BluetoothGatt
                // can invoke onConnectionStateChange(..., STATE_DISCONNECTED) a second time a
                // few milliseconds later (e.g. status=133) when unregistering the client.
                // Clearing this@BleCentralHalAndroid.gatt here both releases the clientIf
                // immediately and filters out any trailing callbacks from this BluetoothGatt.
                clearGatt()
                try {
                    gatt.close()
                } catch (_: Exception) {
                }
                getCallback().onDisconnected()
            }
            else -> {
                Logger.w(TAG, "onConnectionStateChange(): Unexpected newState $newState")
            }
        }
    }

    override fun onMtuChanged(gatt: BluetoothGatt?, mtu: Int, status: Int) {
        Logger.d(TAG, "onMtuChanged: mtu=$mtu status=$status")
        if (status != BluetoothGatt.GATT_SUCCESS) {
            getCallback().onMtuChanged(mtu, IllegalStateException("Expected GATT_SUCCESS but got $status"))
        } else {
            getCallback().onMtuChanged(mtu, null)
        }
    }

    override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
        Logger.d(TAG, "onServicesDiscovered: status=$status")
        if (status != BluetoothGatt.GATT_SUCCESS) {
            setNeedsGattCacheRefresh(true)
            getCallback().onServicesDiscovered(
                hasTargetService = false,
                error = IllegalStateException("Expected GATT_SUCCESS but got $status")
            )
        } else {
            val targetUuid = getTargetServiceUuid()
            val foundService = if (targetUuid != null) gatt.getService(targetUuid.toJavaUuid()) else null
            onServiceFound(foundService)
            setNeedsGattCacheRefresh(foundService == null)
            getCallback().onServicesDiscovered(hasTargetService = foundService != null, error = null)
        }
    }

    private fun handleCharacteristicRead(
        characteristic: BluetoothGattCharacteristic?,
        value: ByteArray?,
        status: Int,
    ) {
        val uuid = characteristic?.uuid?.let { UUID.fromJavaUuid(it) } ?: run {
            Logger.w(TAG, "onCharacteristicRead: ignoring callback with null characteristic or UUID")
            return
        }
        if (status != BluetoothGatt.GATT_SUCCESS) {
            getCallback().onCharacteristicRead(
                uuid,
                null,
                IllegalStateException("onCharacteristicRead: Expected GATT_SUCCESS but got $status")
            )
        } else {
            getCallback().onCharacteristicRead(uuid, value?.let { ByteString(it) }, null)
        }
    }

    override fun onCharacteristicRead(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
        status: Int
    ) = handleCharacteristicRead(characteristic, value, status)

    @Suppress("DEPRECATION")
    @Deprecated(
        "Used natively in Android 12 and lower",
        ReplaceWith("onCharacteristicRead(gatt, characteristic, characteristic.value, status)")
    )
    override fun onCharacteristicRead(
        gatt: BluetoothGatt?,
        characteristic: BluetoothGattCharacteristic?,
        status: Int
    ) = handleCharacteristicRead(characteristic, characteristic?.value, status)

    override fun onCharacteristicWrite(
        gatt: BluetoothGatt?,
        characteristic: BluetoothGattCharacteristic?,
        status: Int
    ) {
        val uuid = characteristic?.uuid?.let { UUID.fromJavaUuid(it) } ?: run {
            Logger.w(TAG, "onCharacteristicWrite: ignoring callback with null characteristic or UUID")
            return
        }
        if (status != BluetoothGatt.GATT_SUCCESS) {
            getCallback().onCharacteristicWrite(
                uuid,
                IllegalStateException("onCharacteristicWrite: Expected GATT_SUCCESS but got $status")
            )
        } else {
            getCallback().onCharacteristicWrite(uuid, null)
        }
    }

    override fun onDescriptorWrite(
        gatt: BluetoothGatt?,
        descriptor: BluetoothGattDescriptor?,
        status: Int
    ) {
        val charUuid = descriptor?.characteristic?.uuid?.let { UUID.fromJavaUuid(it) } ?: run {
            Logger.w(TAG, "onDescriptorWrite: ignoring callback with null descriptor or characteristic UUID")
            return
        }
        if (status != BluetoothGatt.GATT_SUCCESS) {
            getCallback().onDescriptorWrite(
                charUuid,
                IllegalStateException("Expected GATT_SUCCESS but got $status")
            )
        } else {
            getCallback().onDescriptorWrite(charUuid, null)
        }
    }

    private fun handleCharacteristicChanged(
        characteristic: BluetoothGattCharacteristic?,
        value: ByteArray?,
    ) {
        val uuid = characteristic?.uuid?.let { UUID.fromJavaUuid(it) } ?: run {
            Logger.w(TAG, "onCharacteristicChanged: ignoring callback with null characteristic or UUID")
            return
        }
        getCallback().onCharacteristicChanged(uuid, value?.let { ByteString(it) } ?: ByteString())
    }

    override fun onCharacteristicChanged(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray
    ) = handleCharacteristicChanged(characteristic, value)

    @Suppress("DEPRECATION")
    @Deprecated(
        "Used natively in Android 12 and lower",
        ReplaceWith("onCharacteristicChanged(gatt, characteristic, characteristic.value)")
    )
    override fun onCharacteristicChanged(
        gatt: BluetoothGatt?,
        characteristic: BluetoothGattCharacteristic?
    ) = handleCharacteristicChanged(characteristic, characteristic?.value)

    companion object {
        private const val TAG = "AndroidBleCentralGattCallback"
    }
}

internal class BleCentralHalAndroid(
    private val bluetoothManager: BluetoothManager? = getAndroidBluetoothManager(),
) : BleCentralHal {
    companion object {
        private const val TAG = "BleCentralHalAndroid"
        private val CLIENT_CHARACTERISTIC_CONFIG_UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb").toJavaUuid()
    }

    private lateinit var callback: BleCentralHal.Callback
    private var device: BluetoothDevice? = null
    private var configuredViaPeripheralAddress = false
    private var gatt: BluetoothGatt? = null
    private var service: BluetoothGattService? = null
    private var targetServiceUuid: UUID? = null
    private var needsGattCacheRefresh = false
    private val characteristicsByUuid = mutableMapOf<UUID, BluetoothGattCharacteristic>()
    private var l2capSocket: BluetoothSocket? = null
    private var l2capConnectJob: Job? = null
    @Volatile
    private var closed = false

    init {
        requireAndroidBluetoothAdapter(bluetoothManager)
        androidL2capDeferredCloseCoordinator.flushNow("init")
    }

    override val isConnected: Boolean
        get() = gatt != null

    override val requiresPeripheralConnectionBeforeL2cap: Boolean
        get() = configuredViaPeripheralAddress

    override fun setCallback(callback: BleCentralHal.Callback) {
        this.callback = callback
    }

    private val scanCallback: ScanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            Logger.d(TAG, "onScanResult: callbackType=$callbackType result=$result")
            configuredViaPeripheralAddress = false
            device = result.device
            callback.onPeripheralDiscovered()
        }

        override fun onScanFailed(errorCode: Int) {
            Logger.d(TAG, "onScanFailed: errorCode=$errorCode")
            callback.onScanFailed(
                mapAndroidBluetoothNullOrError(
                    bluetoothManager?.adapter,
                    "BLE scan failed with error code $errorCode",
                )
            )
        }
    }

    private val gattCallback = AndroidBleCentralGattCallback(
        getCallback = { callback },
        getGatt = { gatt },
        clearGatt = { gatt = null },
        getTargetServiceUuid = { targetServiceUuid },
        onServiceFound = { service = it },
        setNeedsGattCacheRefresh = { needsGattCacheRefresh = it },
    )

    override fun waitForPowerOn() {
        callback.onPowerOn(checkAndroidBluetoothEnabled(bluetoothManager))
    }

    override fun setPeripheralAddress(peripheralAddress: BlePeripheralAddress): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return setPeripheralAddressTiramisu(peripheralAddress)
        }
        return false
    }

    @RequiresApi(api = Build.VERSION_CODES.TIRAMISU)
    private fun setPeripheralAddressTiramisu(peripheralAddress: BlePeripheralAddress): Boolean {
        val adapter = bluetoothManager?.adapter ?: return false
        val macString = formatAndroidBluetoothAddress(peripheralAddress.address)
        val androidAddressType = when (peripheralAddress.addressType) {
            BleAddressType.PUBLIC -> BluetoothDevice.ADDRESS_TYPE_PUBLIC
            BleAddressType.RANDOM -> BluetoothDevice.ADDRESS_TYPE_RANDOM
        }
        device = adapter.getRemoteLeDevice(macString, androidAddressType)
        configuredViaPeripheralAddress = true
        return true
    }

    override fun startScan(serviceUuid: UUID) {
        val adapter = bluetoothManager?.adapter
        if (adapter == null) {
            callback.onScanFailed(IllegalStateException("Bluetooth is not available on this device"))
            return
        }
        val scanner = try {
            adapter.bluetoothLeScanner
        } catch (e: SecurityException) {
            callback.onScanFailed(
                BluetoothPermissionException("Missing Bluetooth permission to access BLE scanner", e)
            )
            return
        }
        if (scanner == null) {
            callback.onScanFailed(
                mapAndroidBluetoothNullOrError(adapter, "BLE scanner is not available")
            )
            return
        }
        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(serviceUuid.toJavaUuid()))
            .build()
        val settings = ScanSettings.Builder()
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        try {
            scanner.startScan(listOf(filter), settings, scanCallback)
        } catch (e: SecurityException) {
            callback.onScanFailed(
                BluetoothPermissionException("Missing Bluetooth permission to start BLE scan", e)
            )
        } catch (e: IllegalStateException) {
            callback.onScanFailed(
                mapAndroidBluetoothNullOrError(adapter, "Failed to start BLE scan", e)
            )
        }
    }

    override fun stopScan() {
        runBluetoothCleanupSafely(TAG, "stopping BLE scan") {
            bluetoothManager?.adapter?.bluetoothLeScanner?.stopScan(scanCallback)
        }
    }

    override fun onScanStoppedAfterDiscovery() {
        val adapter = bluetoothManager?.adapter ?: return
        try {
            if (adapter.isDiscovering) {
                Logger.i(TAG, "Calling cancelDiscovery()")
                adapter.cancelDiscovery()
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Logger.w(TAG, "Ignoring error when calling cancelDiscovery", e)
        }
    }

    override fun connectToPeripheral() {
        val dev = checkNotNull(device) { "device is null" }
        // Close any previous BluetoothGatt instance from a failed connection attempt before
        // retrying. Failing to call close() leaks a registered clientIf in Android's Bluetooth
        // daemon (com.android.bluetooth) for the lifetime of the process, which can interfere
        // with subsequent BLE connections and ATT MTU negotiation when this device later acts
        // as a BLE peripheral.
        gatt?.let { prevGatt ->
            try {
                prevGatt.disconnect()
            } catch (_: Exception) {
            }
            try {
                prevGatt.close()
            } catch (_: Exception) {
            }
        }
        needsGattCacheRefresh = false
        val adapter = bluetoothManager?.adapter
        gatt = try {
            dev.connectGatt(applicationContext, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        } catch (e: SecurityException) {
            callback.onError(
                BluetoothPermissionException("Missing Bluetooth permission to connect to peripheral", e)
            )
            return
        } catch (e: IllegalStateException) {
            callback.onError(
                mapAndroidBluetoothNullOrError(adapter, "Failed to connect to peripheral", e)
            )
            return
        }
        if (gatt == null) {
            callback.onError(
                mapAndroidBluetoothNullOrError(adapter, "BluetoothDevice.connectGatt() returned null")
            )
        }
    }

    override fun requestMtu(mtu: Int) {
        val g = checkNotNull(gatt) { "gatt is null" }
        try {
            g.requestMtu(mtu)
        } catch (e: SecurityException) {
            callback.onMtuChanged(
                mtu,
                BluetoothPermissionException("Missing Bluetooth permission to request MTU", e),
            )
        } catch (e: IllegalStateException) {
            callback.onMtuChanged(
                mtu,
                mapAndroidBluetoothNullOrError(bluetoothManager?.adapter, "Failed to request MTU", e),
            )
        }
    }

    override fun discoverServices(serviceUuid: UUID) {
        val g = checkNotNull(gatt) { "gatt is null" }
        targetServiceUuid = serviceUuid
        if (needsGattCacheRefresh) {
            try {
                val refreshMethod = g.javaClass.getMethod("refresh")
                val refreshed = refreshMethod.invoke(g) as? Boolean
                Logger.d(TAG, "Called BluetoothGatt.refresh(): $refreshed")
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.w(TAG, "Unable to call BluetoothGatt.refresh()", e)
            }
        }
        val started = try {
            g.discoverServices()
        } catch (e: SecurityException) {
            callback.onServicesDiscovered(
                hasTargetService = false,
                error = BluetoothPermissionException("Missing Bluetooth permission to discover services", e),
            )
            return
        }
        if (!started) {
            callback.onServicesDiscovered(
                hasTargetService = false,
                error = IllegalStateException("discoverServices() returned false")
            )
        }
    }

    override fun discoverCharacteristics(
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?
    ) {
        val svc = checkNotNull(service) { "service is null" }
        characteristicsByUuid.clear()

        val stateChar = svc.getCharacteristic(stateCharacteristicUuid.toJavaUuid())
            ?: run {
                callback.onCharacteristicsDiscovered(null, false, IllegalStateException("State characteristic not found"))
                return
            }
        characteristicsByUuid[stateCharacteristicUuid] = stateChar

        val c2sChar = svc.getCharacteristic(client2ServerCharacteristicUuid.toJavaUuid())
            ?: run {
                callback.onCharacteristicsDiscovered(null, false, IllegalStateException("Client2Server characteristic not found"))
                return
            }
        characteristicsByUuid[client2ServerCharacteristicUuid] = c2sChar

        val s2cChar = svc.getCharacteristic(server2ClientCharacteristicUuid.toJavaUuid())
            ?: run {
                callback.onCharacteristicsDiscovered(null, false, IllegalStateException("Server2Client characteristic not found"))
                return
            }
        characteristicsByUuid[server2ClientCharacteristicUuid] = s2cChar

        var hasIdent = false
        if (identCharacteristicUuid != null) {
            val identChar = svc.getCharacteristic(identCharacteristicUuid.toJavaUuid())
            if (identChar != null) {
                characteristicsByUuid[identCharacteristicUuid] = identChar
                hasIdent = true
            } else {
                Logger.w(TAG, "Ident characteristic requested ($identCharacteristicUuid) but not found")
            }
        }

        var hasL2cap = false
        if (l2capCharacteristicUuid != null) {
            val l2capChar = svc.getCharacteristic(l2capCharacteristicUuid.toJavaUuid())
            if (l2capChar != null) {
                characteristicsByUuid[l2capCharacteristicUuid] = l2capChar
                hasL2cap = true
            } else {
                Logger.i(TAG, "L2CAP characteristic requested but not found")
            }
        }

        callback.onCharacteristicsDiscovered(
            maxWriteSize = null,
            hasL2capCharacteristic = hasL2cap,
            error = null,
            hasIdentCharacteristic = hasIdent,
        )
    }

    override fun readCharacteristic(uuid: UUID) {
        val g = checkNotNull(gatt) { "gatt is null" }
        val char = checkNotNull(characteristicsByUuid[uuid]) { "Characteristic $uuid not found" }
        try {
            g.readCharacteristic(char)
        } catch (e: SecurityException) {
            callback.onCharacteristicRead(
                uuid,
                null,
                BluetoothPermissionException("Missing Bluetooth permission to read characteristic", e),
            )
        }
    }

    override fun enableNotifications(characteristicUuid: UUID) {
        val g = checkNotNull(gatt) { "gatt is null" }
        val characteristic = checkNotNull(characteristicsByUuid[characteristicUuid]) {
            "Characteristic $characteristicUuid not found"
        }
        try {
            if (!g.setCharacteristicNotification(characteristic, true)) {
                callback.onDescriptorWrite(characteristicUuid, IllegalStateException("Error setting notification"))
                return
            }
            val descriptor = characteristic.getDescriptor(CLIENT_CHARACTERISTIC_CONFIG_UUID)
            if (descriptor == null) {
                callback.onDescriptorWrite(
                    characteristicUuid,
                    IllegalStateException("Error getting clientCharacteristicConfig descriptor")
                )
                return
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val rc = g.writeDescriptor(
                    descriptor,
                    BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                )
                if (rc != BluetoothStatusCodes.SUCCESS) {
                    callback.onDescriptorWrite(
                        characteristicUuid,
                        IllegalStateException("Error writing to clientCharacteristicConfig descriptor rc=$rc")
                    )
                }
            } else {
                @Suppress("DEPRECATION")
                descriptor.setValue(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                @Suppress("DEPRECATION")
                if (!g.writeDescriptor(descriptor)) {
                    callback.onDescriptorWrite(
                        characteristicUuid,
                        IllegalStateException("Error writing to clientCharacteristicConfig descriptor")
                    )
                }
            }
        } catch (e: SecurityException) {
            callback.onDescriptorWrite(
                characteristicUuid,
                BluetoothPermissionException("Missing Bluetooth permission to enable notifications", e),
            )
        }
    }

    override fun writeCharacteristic(uuid: UUID, value: ByteString) {
        val g = checkNotNull(gatt) { "gatt is null" }
        val characteristic = checkNotNull(characteristicsByUuid[uuid]) { "Characteristic $uuid not found" }
        val valueBytes = value.toByteArray()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val rc = g.writeCharacteristic(
                    characteristic,
                    valueBytes,
                    BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                )
                if (rc != BluetoothStatusCodes.SUCCESS) {
                    callback.onCharacteristicWrite(
                        uuid,
                        IllegalStateException("Error writing to characteristic ${characteristic.uuid}, rc=$rc")
                    )
                }
            } else {
                @Suppress("DEPRECATION")
                characteristic.setValue(valueBytes)
                @Suppress("DEPRECATION")
                if (!g.writeCharacteristic(characteristic)) {
                    callback.onCharacteristicWrite(
                        uuid,
                        IllegalStateException("Error writing to characteristic ${characteristic.uuid}")
                    )
                }
            }
        } catch (e: SecurityException) {
            callback.onCharacteristicWrite(
                uuid,
                BluetoothPermissionException("Missing Bluetooth permission to write characteristic", e),
            )
        }
    }

    override fun connectL2cap(psm: Int) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            connectL2capQ(psm)
        } else {
            callback.onL2capConnected(null, IllegalStateException("L2CAP only supported on API 29 or later"))
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    private fun connectL2capQ(psm: Int) {
        val dev = checkNotNull(device) { "device is null" }
        androidL2capDeferredCloseCoordinator.flushNow("connectL2cap")
        try {
            val socket = dev.createInsecureL2capChannel(psm)
            l2capSocket = socket
            l2capConnectJob = CoroutineScope(Dispatchers.IO).launch {
                try {
                    socket.connect()
                    if (closed) {
                        try {
                            socket.close()
                        } catch (e: IOException) {
                            Logger.w(TAG, "Error closing late L2CAP socket", e)
                        }
                        return@launch
                    }
                    callback.onL2capConnected(BluetoothSocketL2capChannel(socket), null)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    callback.onL2capConnected(
                        null,
                        mapAndroidBluetoothNullOrError(
                            bluetoothManager?.adapter,
                            "Failed to connect L2CAP channel",
                            e,
                        ),
                    )
                }
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            callback.onL2capConnected(
                null,
                mapAndroidBluetoothNullOrError(
                    bluetoothManager?.adapter,
                    "Failed to create L2CAP channel",
                    e,
                ),
            )
        }
    }

    override fun closeConnectedL2capAttempt() {
        try {
            l2capSocket?.close()
        } catch (e: Exception) {
            Logger.w(TAG, "Error during L2CAP cleanup close", e)
        }
        l2capConnectJob?.cancel()
        l2capConnectJob = null
        l2capSocket = null
    }

    override fun close() {
        if (closed) {
            return
        }
        closed = true
        Logger.d(TAG, "close()")
        runBluetoothCleanupSafely(TAG, "stopping BLE scan on close") {
            bluetoothManager?.adapter?.bluetoothLeScanner?.stopScan(scanCallback)
        }
        runBluetoothCleanupSafely(TAG, "disconnecting GATT on close") {
            gatt?.disconnect()
        }
        runBluetoothCleanupSafely(TAG, "closing GATT on close") {
            gatt?.close()
        }
        gatt = null
        device = null
        configuredViaPeripheralAddress = false
        l2capConnectJob?.cancel()
        l2capConnectJob = null
        l2capSocket?.let { socket ->
            androidL2capDeferredCloseCoordinator.scheduleDeferredClose {
                socket.close()
            }
        }
        l2capSocket = null
    }
}

internal fun formatAndroidBluetoothAddress(address: ByteString): String {
    require(address.size == 6) { "Expected 6-byte Bluetooth address, got ${address.size}" }
    val hexDigits = "0123456789ABCDEF"
    val sb = StringBuilder(17)
    for (i in 0 until 6) {
        if (i > 0) sb.append(':')
        val b = address[i].toInt() and 0xFF
        sb.append(hexDigits[b ushr 4])
        sb.append(hexDigits[b and 0x0F])
    }
    return sb.toString()
}
