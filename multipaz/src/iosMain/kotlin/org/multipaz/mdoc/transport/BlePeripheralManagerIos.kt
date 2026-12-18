package org.multipaz.mdoc.transport

import kotlinx.cinterop.ObjCSignatureOverride
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.toByteString
import kotlinx.io.bytestring.toNSData
import org.multipaz.util.Logger
import org.multipaz.util.UUID
import org.multipaz.util.toKotlinError
import platform.CoreBluetooth.CBATTErrorRequestNotSupported
import platform.CoreBluetooth.CBATTErrorSuccess
import platform.CoreBluetooth.CBATTRequest
import platform.CoreBluetooth.CBAdvertisementDataServiceUUIDsKey
import platform.CoreBluetooth.CBAttributePermissionsReadable
import platform.CoreBluetooth.CBAttributePermissionsWriteable
import platform.CoreBluetooth.CBCentral
import platform.CoreBluetooth.CBCharacteristic
import platform.CoreBluetooth.CBCharacteristicPropertyNotify
import platform.CoreBluetooth.CBCharacteristicPropertyRead
import platform.CoreBluetooth.CBCharacteristicPropertyWriteWithoutResponse
import platform.CoreBluetooth.CBL2CAPChannel
import platform.CoreBluetooth.CBL2CAPPSM
import platform.CoreBluetooth.CBManagerStatePoweredOff
import platform.CoreBluetooth.CBManagerStatePoweredOn
import platform.CoreBluetooth.CBManagerStateResetting
import platform.CoreBluetooth.CBManagerStateUnauthorized
import platform.CoreBluetooth.CBManagerStateUnknown
import platform.CoreBluetooth.CBManagerStateUnsupported
import platform.CoreBluetooth.CBMutableCharacteristic
import platform.CoreBluetooth.CBMutableService
import platform.CoreBluetooth.CBPeripheralManager
import platform.CoreBluetooth.CBPeripheralManagerDelegateProtocol
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSArray
import platform.Foundation.NSError
import platform.darwin.NSObject
import kotlin.concurrent.Volatile

internal fun createBlePeripheralManagerIos(): BlePeripheralManager =
    BlePeripheralManagerImpl(
        hal = BlePeripheralHalIos(),
    )

internal class BlePeripheralHalIos : BlePeripheralHal {
    companion object {
        private const val TAG = "BlePeripheralHalIos"
    }

    private lateinit var callback: BlePeripheralHal.Callback
    private val peripheralManager: CBPeripheralManager
    private var service: CBMutableService? = null
    private val characteristicsByUuid = mutableMapOf<UUID, CBMutableCharacteristic>()
    private var stateCharacteristic: CBMutableCharacteristic? = null
    private var server2ClientCharacteristic: CBMutableCharacteristic? = null
    @Volatile
    private var connectedCentral: CBCentral? = null
    private var nextReadRequestId = 1
    private val pendingReadRequests = mutableMapOf<Int, CBATTRequest>()
    private var pendingNotifyPair: Pair<UUID, ByteString>? = null
    private var publishedL2capPsm: Int? = null
    @Volatile
    private var activeL2capChannel: CoreBluetoothL2capChannel? = null
    @Volatile
    private var sessionEnded = false
    @Volatile
    private var closed = false

    private val peripheralManagerDelegate = object : NSObject(), CBPeripheralManagerDelegateProtocol {
        override fun peripheralManagerDidUpdateState(peripheral: CBPeripheralManager) {
            reportCurrentPowerState()
        }

        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            didReceiveWriteRequests: List<*>
        ) {
            for (attRequest in didReceiveWriteRequests) {
                attRequest as CBATTRequest
                if (sessionEnded || activeL2capChannel != null) {
                    Logger.w(TAG, "Ignoring write request after L2CAP connection or session end")
                    continue
                }
                val charUuid = UUID.fromString(attRequest.characteristic.UUID.UUIDString)
                val data = attRequest.value?.toByteString() ?: ByteString()
                if (connectedCentral == null) {
                    val isStartWrite = attRequest.characteristic == stateCharacteristic &&
                        data.size == 1 &&
                        data[0] == BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()
                    if (!isStartWrite) {
                        Logger.w(
                            TAG,
                            "Ignoring pre-Start write to $charUuid from ${attRequest.central.identifier.UUIDString}"
                        )
                        continue
                    }
                    connectedCentral = attRequest.central
                } else if (attRequest.central.identifier != connectedCentral?.identifier) {
                    Logger.w(
                        TAG,
                        "Ignoring write from ${attRequest.central.identifier.UUIDString}; " +
                            "session bound to ${connectedCentral?.identifier?.UUIDString}"
                    )
                    continue
                }
                val maxWriteLen = attRequest.central.maximumUpdateValueLength.toInt()
                callback.onCharacteristicWriteRequest(
                    uuid = charUuid,
                    value = data,
                    maxWriteSizeForCentral = maxWriteLen
                )
            }
        }

        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            didReceiveReadRequest: CBATTRequest
        ) {
            if (sessionEnded ||
                activeL2capChannel != null ||
                (connectedCentral != null && didReceiveReadRequest.central.identifier != connectedCentral?.identifier)
            ) {
                Logger.w(
                    TAG,
                    "Ignoring read request from ${didReceiveReadRequest.central.identifier.UUIDString}"
                )
                peripheralManager.respondToRequest(didReceiveReadRequest, CBATTErrorRequestNotSupported)
                return
            }
            val requestId = nextReadRequestId++
            pendingReadRequests[requestId] = didReceiveReadRequest
            val charUuid = UUID.fromString(didReceiveReadRequest.characteristic.UUID.UUIDString)
            callback.onCharacteristicReadRequest(requestId, charUuid)
        }

        @ObjCSignatureOverride
        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            central: CBCentral,
            didUnsubscribeFromCharacteristic: CBCharacteristic
        ) {
            if (central.identifier != connectedCentral?.identifier) {
                return
            }
            if (didUnsubscribeFromCharacteristic != stateCharacteristic &&
                didUnsubscribeFromCharacteristic != server2ClientCharacteristic
            ) {
                return
            }
            Logger.i(
                TAG,
                "Central ${central.identifier.UUIDString} unsubscribed from " +
                        didUnsubscribeFromCharacteristic.UUID.UUIDString
            )
            connectedCentral = null
            sessionEnded = true
            callback.onCentralDisconnected()
        }

        override fun peripheralManagerIsReadyToUpdateSubscribers(peripheral: CBPeripheralManager) {
            val pending = pendingNotifyPair ?: return
            pendingNotifyPair = null
            notifyCharacteristicChanged(pending.first, pending.second)
        }

        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            didPublishL2CAPChannel: CBL2CAPPSM,
            error: NSError?
        ) {
            Logger.i(TAG, "peripheralManager didPublishL2CAPChannel")
            if (error != null) {
                callback.onL2capPublished(
                    null,
                    IllegalStateException("peripheralManager didPublishL2CAPChannel failed", error.toKotlinError())
                )
            } else {
                val psm = didPublishL2CAPChannel.toInt()
                publishedL2capPsm = psm
                callback.onL2capPublished(psm, null)
            }
        }

        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            didOpenL2CAPChannel: CBL2CAPChannel?,
            error: NSError?
        ) {
            Logger.i(TAG, "peripheralManager didOpenL2CAPChannel")
            if (error != null || didOpenL2CAPChannel == null) {
                Logger.w(TAG, "peripheralManager didOpenL2CAPChannel error=$error")
            } else {
                val channel = CoreBluetoothL2capChannel(didOpenL2CAPChannel)
                if (closed || sessionEnded || activeL2capChannel != null || connectedCentral != null) {
                    Logger.w(TAG, "Ignoring late or duplicate L2CAP channel connection")
                    channel.close()
                    return
                }
                activeL2capChannel = channel
                callback.onL2capClientConnected(channel)
            }
        }
    }

    init {
        iosL2capDeferredCloseCoordinator.flushNow("init")
        peripheralManager = CBPeripheralManager(
            delegate = peripheralManagerDelegate,
            queue = null,
            options = null
        )
    }

    override fun setCallback(callback: BlePeripheralHal.Callback) {
        this.callback = callback
    }

    private fun reportCurrentPowerState() {
        if (!::callback.isInitialized) {
            return
        }
        when (peripheralManager.state) {
            CBManagerStatePoweredOn -> callback.onPowerOn(null)
            CBManagerStatePoweredOff -> callback.onPowerOn(
                BluetoothNotEnabledException("Bluetooth is not enabled")
            )
            CBManagerStateUnauthorized -> callback.onPowerOn(
                BluetoothPermissionException("Bluetooth permission is not granted")
            )
            CBManagerStateUnsupported -> callback.onPowerOn(
                IllegalStateException("Bluetooth is not supported on this device")
            )
            CBManagerStateUnknown, CBManagerStateResetting -> {
                // Wait for CoreBluetooth to transition to a settled state.
            }
            else -> callback.onPowerOn(
                IllegalStateException("Expected poweredOn, got ${peripheralManager.state}")
            )
        }
    }

    override fun waitForPowerOn() {
        reportCurrentPowerState()
    }

    override fun publishL2capChannel() {
        peripheralManager.publishL2CAPChannelWithEncryption(false)
    }

    override fun closeL2capServer() {
    }

    override fun setupGattServerAndAddService(
        serviceUuid: UUID,
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?,
        encodedL2capPsm: ByteString?
    ) {
        connectedCentral = null
        sessionEnded = false
        pendingReadRequests.clear()
        pendingNotifyPair = null
        service = CBMutableService(
            type = CBUUID.UUIDWithString(serviceUuid.toString()),
            primary = true
        )
        characteristicsByUuid.clear()

        val stateChar = CBMutableCharacteristic(
            type = CBUUID.UUIDWithString(stateCharacteristicUuid.toString()),
            properties = CBCharacteristicPropertyNotify + CBCharacteristicPropertyWriteWithoutResponse,
            value = null,
            permissions = CBAttributePermissionsWriteable,
        )
        stateCharacteristic = stateChar
        characteristicsByUuid[stateCharacteristicUuid] = stateChar

        val c2sChar = CBMutableCharacteristic(
            type = CBUUID.UUIDWithString(client2ServerCharacteristicUuid.toString()),
            properties = CBCharacteristicPropertyWriteWithoutResponse,
            value = null,
            permissions = CBAttributePermissionsWriteable,
        )
        characteristicsByUuid[client2ServerCharacteristicUuid] = c2sChar

        val s2cChar = CBMutableCharacteristic(
            type = CBUUID.UUIDWithString(server2ClientCharacteristicUuid.toString()),
            properties = CBCharacteristicPropertyNotify,
            value = null,
            permissions = CBAttributePermissionsReadable + CBAttributePermissionsWriteable,
        )
        server2ClientCharacteristic = s2cChar
        characteristicsByUuid[server2ClientCharacteristicUuid] = s2cChar

        val charList = mutableListOf<CBMutableCharacteristic>(stateChar, c2sChar, s2cChar)

        if (identCharacteristicUuid != null) {
            val identChar = CBMutableCharacteristic(
                type = CBUUID.UUIDWithString(identCharacteristicUuid.toString()),
                properties = CBCharacteristicPropertyRead,
                value = null,
                permissions = CBAttributePermissionsReadable,
            )
            characteristicsByUuid[identCharacteristicUuid] = identChar
            charList.add(identChar)
        }

        if (l2capCharacteristicUuid != null && encodedL2capPsm != null) {
            val l2capChar = CBMutableCharacteristic(
                type = CBUUID.UUIDWithString(l2capCharacteristicUuid.toString()),
                properties = CBCharacteristicPropertyRead,
                value = encodedL2capPsm.toNSData(),
                permissions = CBAttributePermissionsReadable,
            )
            characteristicsByUuid[l2capCharacteristicUuid] = l2capChar
            charList.add(l2capChar)
        }

        service!!.setCharacteristics((service!!.characteristics ?: emptyList<CBMutableCharacteristic>()) + charList)
        peripheralManager.addService(service!!)
        callback.onServiceAdded(null)
    }

    override fun startAdvertising(serviceUuid: UUID) {
        peripheralManager.startAdvertising(
            mapOf(
                CBAdvertisementDataServiceUUIDsKey to
                        (listOf(CBUUID.UUIDWithString(serviceUuid.toString())) as NSArray)
            )
        )
        callback.onAdvertisingStarted(null)
    }

    override fun stopAdvertising() {
        peripheralManager.stopAdvertising()
    }

    override fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteString) {
        val attRequest = pendingReadRequests.remove(requestId) ?: return
        if (statusSuccess) {
            attRequest.value = value.toNSData()
            peripheralManager.respondToRequest(attRequest, CBATTErrorSuccess)
        } else {
            peripheralManager.respondToRequest(attRequest, CBATTErrorRequestNotSupported)
        }
    }

    override fun notifyCharacteristicChanged(uuid: UUID, value: ByteString) {
        val characteristic = checkNotNull(characteristicsByUuid[uuid]) { "Characteristic $uuid not found" }
        CoroutineScope(Dispatchers.Main).launch {
            if (closed || sessionEnded) {
                return@launch
            }
            val central = connectedCentral
            if (central == null) {
                callback.onNotificationSent(uuid, IllegalStateException("connectedCentral is null"))
                return@launch
            }
            val wasSent = peripheralManager.updateValue(
                value = value.toNSData(),
                forCharacteristic = characteristic,
                onSubscribedCentrals = listOf(central)
            )
            if (wasSent) {
                Logger.i(TAG, "Wrote to characteristic ${characteristic.UUID}")
                callback.onNotificationSent(uuid, null)
            } else {
                Logger.i(TAG, "Not ready to send to characteristic ${characteristic.UUID}, waiting")
                pendingNotifyPair = Pair(uuid, value)
            }
        }
    }

    override fun close() {
        if (closed) {
            return
        }
        closed = true
        sessionEnded = true
        connectedCentral = null
        pendingReadRequests.clear()
        pendingNotifyPair = null
        peripheralManager.stopAdvertising()
        peripheralManager.delegate = null
        val pm = peripheralManager
        val psm = publishedL2capPsm
        val ch = activeL2capChannel
        publishedL2capPsm = null
        service = null
        activeL2capChannel = null
        if (ch != null) {
            iosL2capDeferredCloseCoordinator.scheduleDeferredClose {
                ch.close()
                psm?.let {
                    pm.unpublishL2CAPChannel(it.toUShort())
                }
                pm.removeAllServices()
            }
        } else {
            psm?.let {
                pm.unpublishL2CAPChannel(it.toUShort())
            }
            pm.removeAllServices()
        }
    }
}
