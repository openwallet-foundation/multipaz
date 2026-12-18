package org.multipaz.mdoc.transport

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.os.Build
import android.os.ParcelUuid
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import org.multipaz.context.applicationContext
import org.multipaz.util.Logger
import org.multipaz.util.UUID
import org.multipaz.util.fromJavaUuid
import org.multipaz.util.toHex
import org.multipaz.util.toJavaUuid
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

internal fun createBlePeripheralManagerAndroid(): BlePeripheralManager =
    BlePeripheralManagerImpl(
        hal = BlePeripheralHalAndroid(),
    )

/**
 * Coordinates `BluetoothGattServer.addService()` and `BluetoothGattServer.close()` to work around
 * an AOSP bug in `com.android.bluetooth.gatt.GattServerManager` / `HandleMap`.
 *
 * ### Background on the AOSP `GattServerManager` / `HandleMap` Bug
 * In AOSP's Bluetooth stack:
 * 1. `btif_gatts_add_service` hops across four thread boundaries (`GattThread -> jni_thread ->
 *    main_thread -> jni_thread -> GattThread`) before `GattServerManager.onServiceAddedFromNative()`
 *    runs on `GattThread`.
 * 2. `GattServerManager.unregisterServer()` (invoked by `BluetoothGattServer.close()`) runs
 *    `deleteServices(serverIf)` and `serverMap.remove(serverIf)` synchronously on `GattThread`,
 *    and hops directly `GattThread -> main_thread` (`BTA_GATTS_AppDeregister`).
 * 3. `GattServerManager.onServiceAddedFromNative()` inserts all service, characteristic, and
 *    descriptor handles into `handleMap.entries` **before** checking
 *    `val app = serverMap.getById(serverIf) ?: return`.
 *
 * Consequently, if `BluetoothGattServer.close()` is called while `addService()` is still in flight
 * (before `BluetoothGattServerCallback.onServiceAdded()` fires), `deleteServices(serverIf)` sees no
 * handles in `handleMap` yet, `serverMap.remove(serverIf)` removes the server registration, and
 * `onServiceAddedFromNative()` arrives milliseconds later and permanently orphans `(serverIf,
 * handle=176..186)` in `handleMap.entries`. Because C++ (`GATTS_AddService` in `gatt_api.cc`) frees
 * the handle range on deregistration and reassigns the exact same starting handle (`176`) to the
 * next `BluetoothGattServer`, and `HandleMap.getByHandle(handle)` uses
 * `entries.firstOrNull { it.handle == handle }`, the orphaned `serverIf` entry shadows all future
 * GATT servers on the device (`BtGatt.ContextMap: Context not found for ID=<serverIf>`) until
 * Bluetooth is toggled off and on.
 *
 * To prevent this, if [releaseActiveServer] is called while `addService()` is in flight, closing
 * that server is deferred until its [onServiceAdded] callback arrives (or [fallbackTimeout] elapses).
 */
internal class GattServerCloseCoordinator<S : Any>(
    private val closeServer: (S) -> Unit,
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
    private val fallbackTimeout: Duration = 5.seconds,
) {
    private val lock = Any()
    private var activeServer: S? = null
    private var serviceAddInFlight = false
    private val deferredCloseJobs = mutableMapOf<S, Job>()
    private val mtuNegotiatedPeers = LinkedHashSet<String>()
    private val activitySeenPeers = LinkedHashSet<String>()

    companion object {
        private const val TAG = "GattServerCloseCoordinator"
        private const val MAX_TRACKED_PEERS = 64
    }

    private fun addBounded(set: MutableSet<String>, peerAddress: String) {
        if (peerAddress !in set && set.size >= MAX_TRACKED_PEERS) {
            val iterator = set.iterator()
            if (iterator.hasNext()) {
                iterator.next()
                iterator.remove()
            }
        }
        set.add(peerAddress)
    }

    fun onAddServiceStarted(server: S) {
        synchronized(lock) {
            activeServer = server
            serviceAddInFlight = true
        }
    }

    /**
     * Handles completion of `onServiceAdded` for [server].
     *
     * @return `true` if [server] is still the active GATT server and the caller should forward
     *   `onServiceAdded` to the transport callback; `false` if [server] was retired while
     *   `addService()` was in flight and has now been closed.
     */
    fun onServiceAdded(server: S, status: Int): Boolean {
        val deferredJobToCancel: Job?
        val shouldCloseNow: Boolean
        val isActive: Boolean
        synchronized(lock) {
            val job = deferredCloseJobs.remove(server)
            if (job != null) {
                deferredJobToCancel = job
                shouldCloseNow = true
                isActive = false
            } else if (activeServer === server) {
                serviceAddInFlight = false
                deferredJobToCancel = null
                shouldCloseNow = false
                isActive = true
            } else {
                deferredJobToCancel = null
                shouldCloseNow = false
                isActive = false
            }
        }
        deferredJobToCancel?.cancel()
        if (shouldCloseNow) {
            Logger.w(
                TAG,
                "AOSP bug workaround: onServiceAdded(status=$status) completed for deferred-close " +
                    "BluetoothGattServer; closing gattServer now"
            )
            try {
                closeServer(server)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.w(TAG, "Error closing deferred BluetoothGattServer", e)
            }
        }
        return isActive
    }

    /**
     * Releases the current active server. If `addService()` is still in flight, defers closing
     * until [onServiceAdded] fires (or [fallbackTimeout] elapses).
     */
    fun releaseActiveServer() {
        val serverToCloseImmediately: S?
        val serverToDefer: S?
        synchronized(lock) {
            val server = activeServer ?: return
            activeServer = null
            mtuNegotiatedPeers.clear()
            activitySeenPeers.clear()
            if (serviceAddInFlight) {
                serviceAddInFlight = false
                serverToCloseImmediately = null
                serverToDefer = server
                val job = scope.launch {
                    delay(fallbackTimeout)
                    val timedOutServer = synchronized(lock) {
                        deferredCloseJobs.remove(server)
                    }
                    if (timedOutServer != null) {
                        Logger.w(
                            TAG,
                            "AOSP bug workaround: timed out waiting $fallbackTimeout for " +
                                "onServiceAdded() on deferred-close BluetoothGattServer; closing now"
                        )
                        try {
                            closeServer(server)
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            Logger.w(TAG, "Error closing timed-out deferred BluetoothGattServer", e)
                        }
                    }
                }
                deferredCloseJobs[server] = job
            } else {
                serverToCloseImmediately = server
                serverToDefer = null
            }
        }
        if (serverToDefer != null) {
            Logger.w(
                TAG,
                "AOSP bug workaround: close() called while BluetoothGattServer.addService() is " +
                    "still in flight; deferring gattServer.close() until onServiceAdded() " +
                    "completes to avoid poisoning Android GattServerManager HandleMap"
            )
        }
        if (serverToCloseImmediately != null) {
            try {
                closeServer(serverToCloseImmediately)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.w(TAG, "Error closing BluetoothGattServer", e)
            }
        }
    }

    fun onMtuChanged(peerAddress: String) {
        synchronized(lock) {
            addBounded(mtuNegotiatedPeers, peerAddress)
        }
    }

    fun onGattOrL2capActivity(peerAddress: String? = null) {
        synchronized(lock) {
            if (peerAddress != null) {
                addBounded(activitySeenPeers, peerAddress)
            } else {
                activitySeenPeers.addAll(mtuNegotiatedPeers)
            }
        }
    }

    /**
     * Checks whether a disconnecting peer had negotiated MTU on this server without any GATT
     * attribute read/write requests or L2CAP connections ever reaching the app callback, which is
     * the signature symptom of an already-poisoned `HandleMap` in AOSP's `GattServerManager`.
     *
     * @return `true` if the AOSP `HandleMap` shadowing symptom was detected and logged.
     */
    fun onPeerDisconnected(peerAddress: String): Boolean {
        val suspectedHandleMapPoisoning = synchronized(lock) {
            val hadMtu = mtuNegotiatedPeers.remove(peerAddress)
            val hadActivity = activitySeenPeers.remove(peerAddress)
            hadMtu && !hadActivity
        }
        if (suspectedHandleMapPoisoning) {
            Logger.w(
                TAG,
                "Central $peerAddress disconnected after negotiating MTU without any GATT " +
                    "characteristic/descriptor requests or L2CAP connection reaching " +
                    "BluetoothGattServerCallback. This may be caused by an orphaned HandleMap " +
                    "entry in Android's GattServerManager (AOSP bug); cycling Bluetooth off " +
                    "and on clears the orphaned entry."
            )
        }
        return suspectedHandleMapPoisoning
    }
}

/**
 * Manages GATT server peer binding, per-peer ATT MTU buffering, and peer isolation for
 * [BlePeripheralHalAndroid].
 *
 * On Android, `BluetoothGattServerCallback` delivers `onConnectionStateChange`, `onMtuChanged`, and
 * attribute callbacks for any BLE device connected to the host (such as an already-paired smartwatch
 * or earbuds), not only the mdoc reader engaging this service. This session helper binds
 * [connectedPeer] exclusively when a peer writes [BleTransportConstants.STATE_CHARACTERISTIC_START]
 * (`0x01`) to the State characteristic or connects via L2CAP, buffers ATT MTU per peer address until
 * session binding, and rejects/ignores requests and notifications from unrelated peers.
 */
internal class AndroidBlePeripheralGattSession<D : Any>(
    private val addressOf: (D) -> String,
    private val sendResponse: (peer: D, requestId: Int, status: Int, value: ByteString?) -> Unit,
    private val onMtuChangedCallback: (mtu: Int) -> Unit,
    private val onCharacteristicReadRequestCallback: (requestId: Int, uuid: UUID) -> Unit,
    private val onCharacteristicWriteRequestCallback: (uuid: UUID, value: ByteString) -> Unit,
    private val onNotificationSentCallback: (error: Throwable?) -> Unit,
    private val onCentralDisconnectedCallback: () -> Unit,
    private val onPeerMtuForCloseCoordinator: (peerAddress: String) -> Unit = {},
    private val onPeerActivityForCloseCoordinator: (peerAddress: String) -> Unit = {},
    private val onPeerDisconnectedForCloseCoordinator: (peerAddress: String) -> Unit = {},
) {
    companion object {
        private const val TAG = "AndroidBlePeripheralGattSession"
        private const val MAX_TRACKED_PEERS = 64
        private const val MAX_PENDING_READS = 64
    }

    private val lock = Any()
    private var stateCharacteristicUuid: UUID? = null
    private var boundPeer: D? = null
    private var boundPeerAddress: String? = null
    private var boundViaL2cap: Boolean = false
    private var sessionEnded: Boolean = false
    private val mtuByPeerAddress = LinkedHashMap<String, Int>()
    private val pendingReadDevices = LinkedHashMap<Int, D>()

    val connectedPeer: D?
        get() = synchronized(lock) { boundPeer }

    fun reset(stateCharacteristicUuid: UUID? = null) {
        synchronized(lock) {
            this.stateCharacteristicUuid = stateCharacteristicUuid
            boundPeer = null
            boundPeerAddress = null
            boundViaL2cap = false
            sessionEnded = false
            mtuByPeerAddress.clear()
            pendingReadDevices.clear()
        }
    }

    fun onConnectionStateChange(peer: D, status: Int, newState: Int) {
        if (newState == BluetoothProfile.STATE_CONNECTED) {
            // Do not bind on link-level STATE_CONNECTED; already-connected BLE devices (watches,
            // earbuds, etc.) are reported immediately when openGattServer() is called.
            return
        }
        if (newState != BluetoothProfile.STATE_DISCONNECTED) {
            return
        }
        val peerAddress = addressOf(peer)
        onPeerDisconnectedForCloseCoordinator(peerAddress)
        val wasBoundPeer: Boolean
        synchronized(lock) {
            mtuByPeerAddress.remove(peerAddress)
            val iterator = pendingReadDevices.entries.iterator()
            while (iterator.hasNext()) {
                if (addressOf(iterator.next().value) == peerAddress) {
                    iterator.remove()
                }
            }
            if (boundPeerAddress == peerAddress) {
                boundPeer = null
                boundPeerAddress = null
                boundViaL2cap = false
                sessionEnded = true
                wasBoundPeer = true
            } else {
                wasBoundPeer = false
            }
        }
        if (wasBoundPeer) {
            Logger.i(TAG, "Central $peerAddress disconnected")
            onCentralDisconnectedCallback()
        }
    }

    fun onMtuChanged(peer: D, mtu: Int) {
        val peerAddress = addressOf(peer)
        onPeerMtuForCloseCoordinator(peerAddress)
        val shouldNotify = synchronized(lock) {
            if (peerAddress !in mtuByPeerAddress && mtuByPeerAddress.size >= MAX_TRACKED_PEERS) {
                val firstKey = mtuByPeerAddress.keys.firstOrNull()
                if (firstKey != null) {
                    mtuByPeerAddress.remove(firstKey)
                }
            }
            mtuByPeerAddress[peerAddress] = mtu
            !sessionEnded && !boundViaL2cap && boundPeerAddress == peerAddress
        }
        if (shouldNotify) {
            onMtuChangedCallback(mtu)
        }
    }

    fun onCharacteristicReadRequest(peer: D, requestId: Int, characteristicUuid: UUID) {
        val peerAddress = addressOf(peer)
        onPeerActivityForCloseCoordinator(peerAddress)
        var rejectedReason: String? = null
        synchronized(lock) {
            when {
                sessionEnded -> {
                    rejectedReason =
                        "Ignoring characteristic read from $peerAddress after bound central disconnected"
                }
                boundViaL2cap -> {
                    rejectedReason =
                        "Ignoring characteristic read from $peerAddress after L2CAP connection was established"
                }
                boundPeerAddress != null && boundPeerAddress != peerAddress -> {
                    rejectedReason =
                        "Ignoring characteristic read from $peerAddress; session bound to $boundPeerAddress"
                }
                else -> {
                    if (requestId !in pendingReadDevices && pendingReadDevices.size >= MAX_PENDING_READS) {
                        val firstKey = pendingReadDevices.keys.firstOrNull()
                        if (firstKey != null) {
                            pendingReadDevices.remove(firstKey)
                        }
                    }
                    pendingReadDevices[requestId] = peer
                }
            }
        }
        if (rejectedReason != null) {
            Logger.w(TAG, rejectedReason!!)
            sendResponse(peer, requestId, BluetoothGatt.GATT_FAILURE, null)
        } else {
            onCharacteristicReadRequestCallback(requestId, characteristicUuid)
        }
    }

    fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteString) {
        val peer = synchronized(lock) {
            pendingReadDevices.remove(requestId)
        } ?: return
        sendResponse(
            peer,
            requestId,
            if (statusSuccess) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE,
            value
        )
    }

    fun onDescriptorWriteRequest(peer: D, requestId: Int, responseNeeded: Boolean) {
        val peerAddress = addressOf(peer)
        onPeerActivityForCloseCoordinator(peerAddress)
        val rejectedReason = synchronized(lock) {
            when {
                sessionEnded ->
                    "Ignoring descriptor write from $peerAddress after bound central disconnected"
                boundViaL2cap ->
                    "Ignoring descriptor write from $peerAddress after L2CAP connection was established"
                boundPeerAddress != null && boundPeerAddress != peerAddress ->
                    "Ignoring descriptor write from $peerAddress; session bound to $boundPeerAddress"
                else -> null
            }
        }
        if (rejectedReason != null) {
            Logger.w(TAG, rejectedReason)
            if (responseNeeded) {
                sendResponse(peer, requestId, BluetoothGatt.GATT_FAILURE, null)
            }
        } else if (responseNeeded) {
            sendResponse(peer, requestId, BluetoothGatt.GATT_SUCCESS, null)
        }
    }

    fun onCharacteristicWriteRequest(
        peer: D,
        requestId: Int,
        characteristicUuid: UUID,
        responseNeeded: Boolean,
        value: ByteString,
    ) {
        val peerAddress = addressOf(peer)
        onPeerActivityForCloseCoordinator(peerAddress)
        var rejectedReason: String? = null
        var cachedMtu: Int? = null
        synchronized(lock) {
            when {
                sessionEnded -> {
                    rejectedReason =
                        "Ignoring characteristic write from $peerAddress after bound central disconnected"
                }
                boundViaL2cap -> {
                    rejectedReason =
                        "Ignoring characteristic write from $peerAddress after L2CAP connection was established"
                }
                boundPeerAddress == null -> {
                    val isStartWrite = characteristicUuid == stateCharacteristicUuid &&
                        value.size == 1 &&
                        value[0] == BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()
                    if (isStartWrite) {
                        boundPeer = peer
                        boundPeerAddress = peerAddress
                        boundViaL2cap = false
                        cachedMtu = mtuByPeerAddress[peerAddress]
                    } else {
                        rejectedReason =
                            "Ignoring pre-Start characteristic write to $characteristicUuid from $peerAddress"
                    }
                }
                boundPeerAddress != peerAddress -> {
                    rejectedReason =
                        "Ignoring characteristic write from $peerAddress; session bound to $boundPeerAddress"
                }
            }
        }
        if (rejectedReason != null) {
            Logger.w(TAG, rejectedReason!!)
            if (responseNeeded) {
                sendResponse(peer, requestId, BluetoothGatt.GATT_FAILURE, null)
            }
            return
        }
        if (responseNeeded) {
            sendResponse(peer, requestId, BluetoothGatt.GATT_SUCCESS, null)
        }
        if (cachedMtu != null) {
            onMtuChangedCallback(cachedMtu!!)
        }
        onCharacteristicWriteRequestCallback(characteristicUuid, value)
    }

    fun onNotificationSent(peer: D, status: Int) {
        val peerAddress = addressOf(peer)
        val isBoundPeer = synchronized(lock) {
            !sessionEnded && !boundViaL2cap && boundPeerAddress == peerAddress
        }
        if (!isBoundPeer) {
            Logger.w(TAG, "Ignoring onNotificationSent from unbound peer $peerAddress")
            return
        }
        if (status != BluetoothGatt.GATT_SUCCESS) {
            onNotificationSentCallback(
                IllegalStateException("onNotificationSent: Expected GATT_SUCCESS but got $status")
            )
        } else {
            onNotificationSentCallback(null)
        }
    }

    fun bindL2capPeer(peer: D?): Boolean {
        if (peer != null) {
            onPeerActivityForCloseCoordinator(addressOf(peer))
        }
        return synchronized(lock) {
            if (sessionEnded || boundPeer != null || boundViaL2cap) {
                false
            } else {
                boundPeer = peer
                boundPeerAddress = peer?.let(addressOf)
                boundViaL2cap = true
                true
            }
        }
    }
}

internal class BlePeripheralHalAndroid(
    private val bluetoothManager: BluetoothManager? = getAndroidBluetoothManager(),
) : BlePeripheralHal {
    companion object {
        private const val TAG = "BlePeripheralHalAndroid"
        private val CLIENT_CHARACTERISTIC_CONFIG_UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }

    private lateinit var callback: BlePeripheralHal.Callback
    @Volatile
    private var gattServer: BluetoothGattServer? = null
    private var service: BluetoothGattService? = null
    private val gattServerCloseCoordinator = GattServerCloseCoordinator<BluetoothGattServer>(
        closeServer = { server ->
            runBluetoothCleanupSafely(TAG, "closing GATT server") {
                server.close()
            }
        }
    )
    private val characteristicsByUuid = mutableMapOf<UUID, BluetoothGattCharacteristic>()
    private var advertiser: BluetoothLeAdvertiser? = null
    private val gattSession = AndroidBlePeripheralGattSession<BluetoothDevice>(
        addressOf = { it.address },
        sendResponse = { peer, requestId, status, value ->
            try {
                gattServer?.sendResponse(peer, requestId, status, 0, value?.toByteArray())
            } catch (e: SecurityException) {
                callback.onError(
                    BluetoothPermissionException("Missing Bluetooth permission to send GATT response", e)
                )
            }
        },
        onMtuChangedCallback = { mtu -> callback.onMtuChanged(mtu) },
        onCharacteristicReadRequestCallback = { requestId, uuid ->
            callback.onCharacteristicReadRequest(requestId, uuid)
        },
        onCharacteristicWriteRequestCallback = { uuid, value ->
            callback.onCharacteristicWriteRequest(
                uuid = uuid,
                value = value,
                maxWriteSizeForCentral = null
            )
        },
        onNotificationSentCallback = { error ->
            callback.onNotificationSent(UUID(0UL, 0UL), error)
        },
        onCentralDisconnectedCallback = { callback.onCentralDisconnected() },
        onPeerMtuForCloseCoordinator = { peerAddress ->
            gattServerCloseCoordinator.onMtuChanged(peerAddress)
        },
        onPeerActivityForCloseCoordinator = { peerAddress ->
            gattServerCloseCoordinator.onGattOrL2capActivity(peerAddress)
        },
        onPeerDisconnectedForCloseCoordinator = { peerAddress ->
            gattServerCloseCoordinator.onPeerDisconnected(peerAddress)
        },
    )
    private var l2capServerSocket: BluetoothServerSocket? = null
    private var l2capSocket: BluetoothSocket? = null
    @Volatile
    private var l2capServerClosedIntentionally = false
    @Volatile
    private var closed = false

    init {
        requireAndroidBluetoothAdapter(bluetoothManager)
        androidL2capDeferredCloseCoordinator.flushNow("init")
    }

    override fun setCallback(callback: BlePeripheralHal.Callback) {
        this.callback = callback
    }

    private inner class PerServerGattCallback : BluetoothGattServerCallback() {
        @Volatile
        var server: BluetoothGattServer? = null

        override fun onServiceAdded(status: Int, service: BluetoothGattService?) {
            Logger.d(TAG, "onServiceAdded: $status")
            val srv = server
            if (srv != null && !gattServerCloseCoordinator.onServiceAdded(srv, status)) {
                return
            }
            if (status == BluetoothGatt.GATT_SUCCESS) {
                callback.onServiceAdded(null)
            } else {
                callback.onServiceAdded(IllegalStateException("onServiceAdded: Expected GATT_SUCCESS got $status"))
            }
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            Logger.d(TAG, "onConnectionStateChange: ${device.address} $status + $newState")
            val srv = server ?: return
            if (srv !== gattServer) return
            gattSession.onConnectionStateChange(device, status, newState)
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic
        ) {
            Logger.d(TAG, "onCharacteristicReadRequest: ${device.address} $requestId $offset ${characteristic.uuid}")
            val srv = server ?: return
            if (srv !== gattServer) return
            gattSession.onCharacteristicReadRequest(device, requestId, UUID.fromJavaUuid(characteristic.uuid))
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?
        ) {
            val bytes = value?.let { ByteString(it) } ?: ByteString()
            Logger.d(
                TAG,
                "onCharacteristicWriteRequest: ${device.address} $requestId $offset " +
                        "${characteristic.uuid} ${bytes.toHex()}"
            )
            val srv = server ?: return
            if (srv !== gattServer) return
            gattSession.onCharacteristicWriteRequest(
                peer = device,
                requestId = requestId,
                characteristicUuid = UUID.fromJavaUuid(characteristic.uuid),
                responseNeeded = responseNeeded,
                value = bytes
            )
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?
        ) {
            val bytes = value?.let { ByteString(it) } ?: ByteString()
            if (Logger.isDebugEnabled) {
                Logger.d(
                    TAG,
                    "onDescriptorWriteRequest: ${device.address} ${descriptor.characteristic.uuid} " +
                            "$offset ${bytes.toHex()}"
                )
            }
            val srv = server ?: return
            if (srv !== gattServer) return
            gattSession.onDescriptorWriteRequest(device, requestId, responseNeeded)
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            Logger.d(TAG, "Negotiated MTU $mtu for ${device.address}")
            val srv = server ?: return
            if (srv !== gattServer) return
            gattSession.onMtuChanged(device, mtu)
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            Logger.d(TAG, "onNotificationSent $status for ${device.address}")
            val srv = server ?: return
            if (srv !== gattServer) return
            gattSession.onNotificationSent(device, status)
        }
    }

    private val advertiseCallback: AdvertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
            callback.onAdvertisingStarted(null)
        }

        override fun onStartFailure(errorCode: Int) {
            callback.onAdvertisingStarted(
                mapAndroidBluetoothNullOrError(
                    bluetoothManager?.adapter,
                    "Starting advertising failed with $errorCode",
                )
            )
        }
    }

    override fun waitForPowerOn() {
        callback.onPowerOn(checkAndroidBluetoothEnabled(bluetoothManager))
    }

    override fun publishL2capChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            androidL2capDeferredCloseCoordinator.flushNow("publishL2cap")
            try {
                val adapter = requireAndroidBluetoothAdapter(bluetoothManager)
                val serverSocket = adapter.listenUsingInsecureL2capChannel()
                l2capServerSocket = serverSocket
                val psm = serverSocket.psm
                CoroutineScope(Dispatchers.IO).launch {
                    l2capAcceptLoop(serverSocket)
                }
                callback.onL2capPublished(psm, null)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                callback.onL2capPublished(
                    null,
                    mapAndroidBluetoothNullOrError(
                        bluetoothManager?.adapter,
                        "Failed to publish L2CAP channel",
                        e,
                    ),
                )
            }
        } else {
            Logger.w(TAG, "L2CAP only supported on API 29 or later")
            callback.onL2capPublished(null, null)
        }
    }

    private fun l2capAcceptLoop(serverSocket: BluetoothServerSocket) {
        try {
            val socket = serverSocket.accept()
            if (closed) {
                try {
                    socket.close()
                } catch (e: IOException) {
                    Logger.w(TAG, "Error closing late L2CAP socket", e)
                }
                return
            }
            if (!gattSession.bindL2capPeer(socket.remoteDevice)) {
                Logger.w(TAG, "Ignoring L2CAP connection from ${socket.remoteDevice?.address}; session already bound")
                try {
                    socket.close()
                } catch (e: IOException) {
                    Logger.w(TAG, "Error closing rejected L2CAP socket", e)
                }
                return
            }
            l2capSocket = socket
            try {
                serverSocket.close()
            } catch (_: Exception) {
            }
            l2capServerSocket = null
            callback.onL2capClientConnected(BluetoothSocketL2capChannel(socket))
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            if (l2capServerClosedIntentionally) {
                Logger.d(TAG, "Ignoring L2CAP accept error after intentional close", e)
            } else {
                callback.onError(IllegalStateException("Accepting L2CAP socket failed", e))
            }
        }
    }

    override fun closeL2capServer() {
        l2capServerClosedIntentionally = true
        try {
            l2capServerSocket?.close()
        } catch (_: Exception) {
        }
        l2capServerSocket = null
    }

    private fun addCharacteristic(
        characteristicUuid: UUID,
        properties: Int,
        permissions: Int,
    ): BluetoothGattCharacteristic {
        val characteristic = BluetoothGattCharacteristic(
            characteristicUuid.toJavaUuid(),
            properties,
            permissions
        )
        if (properties and BluetoothGattCharacteristic.PROPERTY_NOTIFY != 0) {
            val descriptor = BluetoothGattDescriptor(
                CLIENT_CHARACTERISTIC_CONFIG_UUID.toJavaUuid(),
                BluetoothGattDescriptor.PERMISSION_WRITE
            )
            @Suppress("DEPRECATION")
            descriptor.setValue(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
            characteristic.addDescriptor(descriptor)
        }
        service!!.addCharacteristic(characteristic)
        characteristicsByUuid[characteristicUuid] = characteristic
        return characteristic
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
        // Defensively release any previous BluetoothGattServer instance before opening a new one
        // so we never leak a serverIf registration or orphan HandleMap entries in Android's
        // Bluetooth daemon.
        gattServerCloseCoordinator.releaseActiveServer()
        gattServer = null
        service = null
        gattSession.reset(stateCharacteristicUuid = stateCharacteristicUuid)

        val manager = bluetoothManager
        if (manager == null) {
            callback.onServiceAdded(IllegalStateException("Bluetooth is not available on this device"))
            return
        }
        val perServerCallback = PerServerGattCallback()
        val newServer = try {
            manager.openGattServer(applicationContext, perServerCallback)
        } catch (e: SecurityException) {
            callback.onServiceAdded(
                BluetoothPermissionException("Missing Bluetooth permission to open GATT server", e)
            )
            return
        }
        if (newServer == null) {
            callback.onServiceAdded(
                mapAndroidBluetoothNullOrError(
                    manager.adapter,
                    "BluetoothManager.openGattServer() returned null",
                )
            )
            return
        }
        perServerCallback.server = newServer
        gattServer = newServer
        service = BluetoothGattService(
            serviceUuid.toJavaUuid(),
            BluetoothGattService.SERVICE_TYPE_PRIMARY
        )
        characteristicsByUuid.clear()

        addCharacteristic(
            characteristicUuid = stateCharacteristicUuid,
            properties = BluetoothGattCharacteristic.PROPERTY_NOTIFY +
                    BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            permissions = BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        addCharacteristic(
            characteristicUuid = client2ServerCharacteristicUuid,
            properties = BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            permissions = BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        addCharacteristic(
            characteristicUuid = server2ClientCharacteristicUuid,
            properties = BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            permissions = BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        if (identCharacteristicUuid != null) {
            addCharacteristic(
                characteristicUuid = identCharacteristicUuid,
                properties = BluetoothGattCharacteristic.PROPERTY_READ,
                permissions = BluetoothGattCharacteristic.PERMISSION_READ
            )
        }
        if (l2capCharacteristicUuid != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            addCharacteristic(
                characteristicUuid = l2capCharacteristicUuid,
                properties = BluetoothGattCharacteristic.PROPERTY_READ,
                permissions = BluetoothGattCharacteristic.PERMISSION_READ
            )
        }
        gattServerCloseCoordinator.onAddServiceStarted(newServer)
        val addServiceError: Throwable? = try {
            if (newServer.addService(service!!)) {
                null
            } else {
                mapAndroidBluetoothNullOrError(
                    manager.adapter,
                    "BluetoothGattServer.addService() returned false",
                )
            }
        } catch (e: SecurityException) {
            BluetoothPermissionException("Missing Bluetooth permission to add GATT service", e)
        } catch (e: IllegalStateException) {
            mapAndroidBluetoothNullOrError(manager.adapter, "BluetoothGattServer.addService() failed", e)
        }
        if (addServiceError != null) {
            gattServerCloseCoordinator.onServiceAdded(newServer, BluetoothGatt.GATT_FAILURE)
            gattServerCloseCoordinator.releaseActiveServer()
            gattServer = null
            service = null
            callback.onServiceAdded(addServiceError)
        }
    }

    override fun startAdvertising(serviceUuid: UUID) {
        val adapter = bluetoothManager?.adapter
        if (adapter == null) {
            callback.onAdvertisingStarted(IllegalStateException("Bluetooth is not available on this device"))
            return
        }
        advertiser = try {
            adapter.bluetoothLeAdvertiser
        } catch (e: SecurityException) {
            callback.onAdvertisingStarted(
                BluetoothPermissionException("Missing Bluetooth permission to access BLE advertiser", e)
            )
            return
        }
        if (advertiser == null) {
            callback.onAdvertisingStarted(
                mapAndroidBluetoothNullOrError(adapter, "BLE advertiser is not available")
            )
            return
        }
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeTxPowerLevel(false)
            .addServiceUuid(ParcelUuid(serviceUuid.toJavaUuid()))
            .build()
        Logger.d(TAG, "Started advertising UUID $serviceUuid")
        try {
            advertiser!!.startAdvertising(settings, data, advertiseCallback)
        } catch (e: SecurityException) {
            advertiser = null
            callback.onAdvertisingStarted(
                BluetoothPermissionException("Missing Bluetooth permission to start BLE advertising", e)
            )
        } catch (e: IllegalStateException) {
            advertiser = null
            callback.onAdvertisingStarted(
                mapAndroidBluetoothNullOrError(adapter, "Failed to start BLE advertising", e)
            )
        }
    }

    override fun stopAdvertising() {
        runBluetoothCleanupSafely(TAG, "stopping BLE advertising") {
            advertiser?.stopAdvertising(advertiseCallback)
        }
    }

    override fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteString) {
        gattSession.sendReadResponse(requestId, statusSuccess, value)
    }

    override fun notifyCharacteristicChanged(uuid: UUID, value: ByteString) {
        val gServer = checkNotNull(gattServer) { "gattServer is null" }
        val device = checkNotNull(gattSession.connectedPeer) { "connectedDevice is null" }
        val characteristic = checkNotNull(characteristicsByUuid[uuid]) { "Characteristic $uuid not found" }
        val valueBytes = value.toByteArray()

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val rc = gServer.notifyCharacteristicChanged(device, characteristic, false, valueBytes)
                if (rc != BluetoothStatusCodes.SUCCESS) {
                    callback.onNotificationSent(
                        uuid,
                        IllegalStateException("Error notifyCharacteristicChanged on characteristic $uuid rc=$rc")
                    )
                }
            } else {
                @Suppress("DEPRECATION")
                characteristic.setValue(valueBytes)
                @Suppress("DEPRECATION")
                if (!gServer.notifyCharacteristicChanged(device, characteristic, false)) {
                    callback.onNotificationSent(
                        uuid,
                        IllegalStateException("Error notifyCharacteristicChanged on characteristic $uuid")
                    )
                }
            }
        } catch (e: SecurityException) {
            callback.onNotificationSent(
                uuid,
                BluetoothPermissionException("Missing Bluetooth permission to notify characteristic", e),
            )
        }
    }

    override fun close() {
        if (closed) {
            return
        }
        closed = true
        Logger.d(TAG, "close()")
        gattSession.reset(null)
        runBluetoothCleanupSafely(TAG, "stopping BLE advertising on close") {
            advertiser?.stopAdvertising(advertiseCallback)
        }
        advertiser = null
        // Release the BluetoothGattServer via GattServerCloseCoordinator:
        // - If addService() has already completed, gattServer.close() is called immediately
        //   (GattServerManager.unregisterServer() already calls deleteServices(serverIf) for all
        //   services owned by serverIf, so calling removeService() first is redundant).
        // - If addService() is still in flight, gattServer.close() is deferred until
        //   onServiceAdded() arrives so we never orphan entries in GattServerManager's HandleMap.
        gattServerCloseCoordinator.releaseActiveServer()
        gattServer = null
        service = null
        l2capServerClosedIntentionally = true
        try {
            l2capServerSocket?.close()
        } catch (_: Exception) {
        }
        l2capServerSocket = null
        l2capSocket?.let { socket ->
            androidL2capDeferredCloseCoordinator.scheduleDeferredClose {
                socket.close()
            }
        }
        l2capSocket = null
    }
}
