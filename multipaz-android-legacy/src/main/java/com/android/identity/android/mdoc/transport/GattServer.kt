/*
 * Copyright 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.identity.android.mdoc.transport

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Build
import com.android.identity.android.legacy.Hkdf
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.mdoc.transport.BluetoothPermissionException
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.ArrayDeque
import java.util.Queue
import java.util.UUID

@Suppress("deprecation")
@SuppressLint("MissingPermission")
internal class GattServer(
    private val context: Context,
    private val bluetoothManager: BluetoothManager,
    private val serviceUuid: UUID,
    private val encodedEDeviceKeyBytes: ByteArray?,
    var characteristicStateUuid: UUID,
    var characteristicClient2ServerUuid: UUID,
    var characteristicServer2ClientUuid: UUID,
    var characteristicIdentUuid: UUID?,
    var characteristicL2CAPUuid: UUID?
) : BluetoothGattServerCallback() {
    var psm: Int? = null
        private set
    var listener: Listener? = null

    // This is what the 16-bit UUID 0x29 0x02 is encoded like.
    private var clientCharacteristicConfigUuid = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    @Volatile
    private var inhibitCallbacks = false
    private var characteristicState: BluetoothGattCharacteristic? = null
    private var characteristicClient2Server: BluetoothGattCharacteristic? = null
    private var characteristicServer2Client: BluetoothGattCharacteristic? = null
    private var characteristicIdent: BluetoothGattCharacteristic? = null
    private var characteristicL2CAP: BluetoothGattCharacteristic? = null
    private var incomingMessage = ByteArrayOutputStream()
    private var writingQueue: Queue<ByteArray> = ArrayDeque()
    private var gattServer: BluetoothGattServer? = null
    private val peerLock = Any()
    private var currentConnection: BluetoothDevice? = null
    private var boundViaL2cap = false
    private var sessionEnded = false
    private val mtuByPeerAddress = LinkedHashMap<String, Int>()
    private var negotiatedMtu = 0
    private var l2capServer: L2CAPServer? = null
    private var identValue: ByteArray? = null
    private var usingL2CAP = false

    internal var responseSenderForTesting: ((
        device: BluetoothDevice,
        requestId: Int,
        status: Int,
        value: ByteArray?,
    ) -> Unit)? = null

    internal var notificationSenderForTesting: ((
        device: BluetoothDevice,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ) -> Boolean)? = null

    internal fun currentCharacteristicValueSizeForTesting(): Int = characteristicValueSize

    internal fun tryBindL2cap(): Boolean = synchronized(peerLock) {
        if (sessionEnded || currentConnection != null || boundViaL2cap) {
            false
        } else {
            boundViaL2cap = true
            true
        }
    }

    internal fun markL2capDisconnected() {
        synchronized(peerLock) {
            if (boundViaL2cap) {
                boundViaL2cap = false
                sessionEnded = true
            }
        }
    }

    private fun sendGattResponse(
        device: BluetoothDevice,
        requestId: Int,
        status: Int,
        value: ByteArray?,
    ) {
        val sender = responseSenderForTesting
        if (sender != null) {
            sender(device, requestId, status, value)
        } else {
            gattServer?.sendResponse(device, requestId, status, 0, value)
        }
    }

    fun setEDeviceKeyBytes(encodedEDeviceKeyBytes: ByteArray) {
        val ikm: ByteArray = encodedEDeviceKeyBytes
        val info = "BLEIdent".toByteArray()
        val salt = null
        identValue = Hkdf.deriveKey(Algorithm.HMAC_SHA256, ikm, salt, info, 16)
    }

    @SuppressLint("NewApi")
    fun start(): Boolean {
        if (encodedEDeviceKeyBytes != null) {
            setEDeviceKeyBytes(encodedEDeviceKeyBytes)
        }
        val adapter = bluetoothManager.adapter
        gattServer = try {
            bluetoothManager.openGattServer(context, this)
        } catch (e: SecurityException) {
            reportError(
                BluetoothPermissionException("Missing Bluetooth permission to open GATT server", e)
            )
            return false
        }
        if (gattServer == null) {
            reportError(DataTransportBle.mapBluetoothNullOrError(adapter, "Error starting Gatt Server"))
            return false
        }
        val service = BluetoothGattService(
            serviceUuid,
            BluetoothGattService.SERVICE_TYPE_PRIMARY
        )
        var c: BluetoothGattCharacteristic
        var d: BluetoothGattDescriptor

        // State
        c = BluetoothGattCharacteristic(
            characteristicStateUuid, BluetoothGattCharacteristic.PROPERTY_NOTIFY
                    or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        d = BluetoothGattDescriptor(
            clientCharacteristicConfigUuid,
            BluetoothGattDescriptor.PERMISSION_WRITE
        )
        d.setValue(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
        c.addDescriptor(d)
        service.addCharacteristic(c)
        characteristicState = c

        // Client2Server
        c = BluetoothGattCharacteristic(
            characteristicClient2ServerUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        service.addCharacteristic(c)
        characteristicClient2Server = c

        // Server2Client
        c = BluetoothGattCharacteristic(
            characteristicServer2ClientUuid,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        d = BluetoothGattDescriptor(
            clientCharacteristicConfigUuid,
            BluetoothGattDescriptor.PERMISSION_WRITE
        )
        d.setValue(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
        c.addDescriptor(d)
        service.addCharacteristic(c)
        characteristicServer2Client = c

        // Ident
        if (characteristicIdentUuid != null) {
            c = BluetoothGattCharacteristic(
                characteristicIdentUuid,
                BluetoothGattCharacteristic.PROPERTY_READ,
                BluetoothGattCharacteristic.PERMISSION_READ
            )
            service.addCharacteristic(c)
            characteristicIdent = c
        }

        // Offers support to L2CAP when we have UUID characteristic and the OS version support it
        usingL2CAP =
            characteristicL2CAPUuid != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
        Logger.i(TAG, "Is L2CAP supported: $usingL2CAP")
        if (usingL2CAP) {
            // Start L2CAP socket server
            l2capServer = L2CAPServer(
                listener = object : L2CAPServer.Listener {
                    override fun onPeerConnected() {
                        reportPeerConnected()
                    }

                    override fun onPeerDisconnected() {
                        markL2capDisconnected()
                        reportPeerDisconnected()
                    }

                    override fun onMessageReceived(data: ByteArray) {
                        reportMessageReceived(data)
                    }

                    override fun onError(error: Throwable) {
                        reportError(error)
                    }
                },
                onPeerAccepted = { tryBindL2cap() },
            )
            psm = try {
                if (adapter == null) {
                    null
                } else {
                    l2capServer!!.start(adapter)
                }
            } catch (e: SecurityException) {
                l2capServer = null
                usingL2CAP = false
                reportError(
                    BluetoothPermissionException("Missing Bluetooth permission to start L2CAP server", e)
                )
                return false
            }
            if (psm == null) {
                Logger.w(TAG, "Error starting L2CAP server")
                l2capServer = null
                usingL2CAP = false
            } else {
                Logger.i(TAG, "Listening on L2CAP with PSM ${psm}")
                c = BluetoothGattCharacteristic(
                    characteristicL2CAPUuid,
                    BluetoothGattCharacteristic.PROPERTY_READ,
                    BluetoothGattCharacteristic.PERMISSION_READ
                )
                service.addCharacteristic(c)
                characteristicL2CAP = c
            }
        }
        try {
            gattServer!!.addService(service)
        } catch (e: SecurityException) {
            reportError(
                BluetoothPermissionException("Missing Bluetooth permission to add GATT service", e)
            )
            return false
        } catch (e: IllegalStateException) {
            reportError(
                DataTransportBle.mapBluetoothNullOrError(
                    adapter,
                    "Failed to add GATT service",
                    e,
                )
            )
            return false
        }
        return true
    }

    fun stop() {
        Logger.i(TAG, "stop")
        inhibitCallbacks = true
        synchronized(peerLock) {
            sessionEnded = true
            mtuByPeerAddress.clear()
        }
        if (l2capServer != null) {
            l2capServer!!.stop()
            l2capServer = null
        }
        if (gattServer != null) {
            // used to convey we want to shutdown once all write are done.
            sendMessage(ByteArray(0))
        }
    }

    override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
        Logger.d(TAG, "onConnectionStateChange: ${device.address} $status + $newState")
        if (newState == BluetoothProfile.STATE_DISCONNECTED) {
            val disconnectedBoundPeer = synchronized(peerLock) {
                mtuByPeerAddress.remove(device.address)
                if (!boundViaL2cap && currentConnection != null && device.address == currentConnection!!.address) {
                    currentConnection = null
                    sessionEnded = true
                    true
                } else {
                    false
                }
            }
            if (disconnectedBoundPeer) {
                Logger.d(
                    TAG,
                    "Device ${device.address} which we're currently connected to, has disconnected"
                )
                incomingMessage.reset()
                reportPeerDisconnected()
            }
        }
    }

    @SuppressLint("NewApi")
    override fun onCharacteristicReadRequest(
        device: BluetoothDevice, requestId: Int, offset: Int,
        characteristic: BluetoothGattCharacteristic
    ) {
        if (inhibitCallbacks) {
            return
        }
        Logger.d(TAG, "onCharacteristicReadRequest: ${device.address} $requestId " +
                "$offset ${characteristic.uuid}")
        if (gattServer == null && responseSenderForTesting == null) {
            return
        }
        val rejectReason = synchronized(peerLock) {
            when {
                sessionEnded ->
                    "Ignoring characteristic read request from ${device.address} after session ended"
                boundViaL2cap ->
                    "Ignoring characteristic read request from ${device.address} after L2CAP connection was established"
                currentConnection != null && device.address != currentConnection!!.address ->
                    "Ignoring characteristic read request from ${device.address} " +
                        "since we're already connected to ${currentConnection!!.address}"
                else -> null
            }
        }
        if (rejectReason != null) {
            Logger.e(TAG, rejectReason)
            try {
                sendGattResponse(
                    device,
                    requestId,
                    BluetoothGatt.GATT_FAILURE,
                    null
                )
            } catch (e: SecurityException) {
                reportError(e)
            }
            return
        }
        if (characteristicIdentUuid != null && characteristic.uuid == characteristicIdentUuid) {
            try {
                val ident = if (identValue != null) identValue!! else ByteArray(0)
                sendGattResponse(
                    device,
                    requestId,
                    BluetoothGatt.GATT_SUCCESS,
                    ident
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                reportError(e)
            }
        } else if (characteristicL2CAP != null && characteristic.uuid == characteristicL2CAPUuid) {
            if (!usingL2CAP) {
                reportError(Error("Unexpected read request for L2CAP characteristic, not supported"))
                return
            }
            val currentPsm = psm ?: run {
                reportError(IllegalStateException("L2CAP PSM not available"))
                return
            }
            // TODO: it's not clear this is the right way to encode the PSM and 18013-5 doesn't
            //   seem to give enough guidance on it.
            val encodedPsmValue = ByteBuffer.allocate(4).putInt(currentPsm).array()
            try {
                sendGattResponse(
                    device,
                    requestId,
                    BluetoothGatt.GATT_SUCCESS,
                    encodedPsmValue
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                reportError(e)
            }
        } else {
            reportError(
                Error(
                    "Read on unexpected characteristic with UUID "
                            + characteristic.uuid
                )
            )
        }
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
        if (inhibitCallbacks) {
            return
        }
        val bytes = value ?: ByteArray(0)
        val charUuid = characteristic.uuid
        Logger.d(
            TAG,
            "onCharacteristicWriteRequest: ${device.address} $requestId " +
                "$offset ${characteristic.uuid} ${ByteString(bytes).toHex()}"
        )

        var rejectReason: String? = null
        var boundConnection: BluetoothDevice? = null
        synchronized(peerLock) {
            boundConnection = currentConnection
            when {
                sessionEnded -> {
                    rejectReason =
                        "Ignoring characteristic write request from ${device.address} after session ended"
                }
                boundViaL2cap -> {
                    rejectReason =
                        "Ignoring characteristic write request from ${device.address} " +
                            "after L2CAP connection was established"
                }
                boundConnection != null && device.address != boundConnection!!.address -> {
                    rejectReason =
                        "Ignoring characteristic write request from ${device.address} " +
                            "since we're already connected to ${boundConnection!!.address}"
                }
            }
        }
        if (rejectReason != null) {
            Logger.e(TAG, rejectReason!!)
            if (responseNeeded) {
                try {
                    sendGattResponse(
                        device,
                        requestId,
                        BluetoothGatt.GATT_FAILURE,
                        null
                    )
                } catch (e: SecurityException) {
                    reportError(e)
                }
            }
            return
        }
        if (charUuid == characteristicStateUuid) {
            if (bytes.size != 1) {
                reportError(
                    IllegalStateException("Invalid data length ${bytes.size} for state characteristic")
                )
                return
            }
            if (bytes[0].toInt() == 0x01) {
                val startRejectReason = synchronized(peerLock) {
                    when {
                        sessionEnded ->
                            "Ignoring connection attempt from ${device.address} after session ended"
                        boundViaL2cap ->
                            "Ignoring connection attempt from ${device.address} after L2CAP connection was established"
                        currentConnection != null ->
                            "Ignoring connection attempt from ${device.address} " +
                                "since we're already connected to ${currentConnection!!.address}"
                        else -> {
                            currentConnection = device
                            mtuByPeerAddress[device.address]?.let { mtu ->
                                negotiatedMtu = mtu
                                characteristicValueSizeMemoized = 0
                            }
                            null
                        }
                    }
                }
                if (startRejectReason != null) {
                    Logger.e(TAG, startRejectReason)
                    if (responseNeeded) {
                        try {
                            sendGattResponse(
                                device,
                                requestId,
                                BluetoothGatt.GATT_FAILURE,
                                null
                            )
                        } catch (e: SecurityException) {
                            reportError(e)
                        }
                    }
                    return
                }
                // Close server socket only after winning the atomic GATT-vs-L2CAP bind lock.
                stopL2CAPServer()
                Logger.d(
                    TAG,
                    "Received connection (state 0x01 on State characteristic) " +
                        "from ${device.address}"
                )
                reportPeerConnected()
            } else if (bytes[0].toInt() == 0x02) {
                if (boundConnection == null) {
                    reportError(
                        IllegalStateException("Write 0x02 on State but not connected yet")
                    )
                    return
                }
                reportTransportSpecificSessionTermination()
            } else {
                reportError(IllegalStateException("Invalid byte ${bytes[0]} for state characteristic"))
            }
        } else if (charUuid == characteristicClient2ServerUuid) {
            if (bytes.isEmpty()) {
                reportError(Error("Invalid value with length ${bytes.size}"))
                return
            }
            if (boundConnection == null) {
                // We expect a write 0x01 on the State characteristic before we consider
                // the device to be connected.
                reportError(Error("Write on Client2Server but not connected yet"))
                return
            }
            val payloadSize = bytes.size - 1
            if (incomingMessage.size().toLong() + payloadSize > MAX_GATT_MESSAGE_BYTES) {
                incomingMessage.reset()
                reportError(Error("Incoming message exceeds maximum size ($MAX_GATT_MESSAGE_BYTES bytes)"))
                return
            }
            incomingMessage.write(bytes, 1, payloadSize)
            val isLast = (bytes[0].toInt() == 0x00)
            Logger.dHex(
                TAG,
                "Received chunk with ${bytes.size} bytes " +
                    "(last=$isLast), incomingMessage.length=${incomingMessage.size()}",
                ByteString(bytes)
            )
            if (bytes[0].toInt() == 0x00) {
                // Last message.
                val entireMessage = incomingMessage.toByteArray()
                incomingMessage.reset()
                reportMessageReceived(entireMessage)
            } else if (bytes[0].toInt() == 0x01) {
                if (bytes.size != characteristicValueSize) {
                    Logger.w(
                        TAG,
                        "Client2Server received ${bytes.size} bytes which is not the " +
                            "expected $characteristicValueSize bytes"
                    )
                    return
                }
            } else {
                reportError(
                    Error(
                        "Invalid first byte ${bytes[0]} in Client2Server data chunk, expected 0 or 1"
                    )
                )
                return
            }
            if (responseNeeded) {
                try {
                    sendGattResponse(
                        device,
                        requestId,
                        BluetoothGatt.GATT_SUCCESS,
                        null
                    )
                } catch (e: SecurityException) {
                    reportError(e)
                }
            }
        } else {
            reportError(
                Error(
                    "Write on unexpected characteristic with UUID ${characteristic.uuid}"
                )
            )
        }
    }

    private fun stopL2CAPServer() {
        // Close server socket when the connection was done by state characteristic
        if (l2capServer != null) {
            l2capServer!!.stop()
            l2capServer = null
        }
        usingL2CAP = false
    }

    override fun onDescriptorReadRequest(
        device: BluetoothDevice, requestId: Int, offset: Int,
        descriptor: BluetoothGattDescriptor
    ) {
        Logger.d(TAG, "onDescriptorReadRequest: ${device.address} " +
                "${descriptor.characteristic.uuid} ${descriptor.characteristic.uuid} $offset")
        /* Do nothing */
    }

    override fun onDescriptorWriteRequest(
        device: BluetoothDevice, requestId: Int,
        descriptor: BluetoothGattDescriptor,
        preparedWrite: Boolean, responseNeeded: Boolean,
        offset: Int, value: ByteArray?
    ) {
        if (inhibitCallbacks) {
            return
        }
        val bytes = value ?: ByteArray(0)
        if (Logger.isDebugEnabled) {
            Logger.d(
                TAG, "onDescriptorWriteRequest: ${device.address}" +
                        "${descriptor.characteristic.uuid} $offset ${ByteString(bytes).toHex()}"
            )
        }
        val rejectReason = synchronized(peerLock) {
            when {
                sessionEnded ->
                    "Ignoring descriptor write request from ${device.address} after session ended"
                boundViaL2cap ->
                    "Ignoring descriptor write request from ${device.address} after L2CAP connection was established"
                currentConnection != null && device.address != currentConnection!!.address ->
                    "Ignoring descriptor write request from ${device.address} " +
                        "since we're already connected to ${currentConnection!!.address}"
                else -> null
            }
        }
        if (rejectReason != null) {
            Logger.e(TAG, rejectReason)
            if (responseNeeded) {
                try {
                    sendGattResponse(
                        device,
                        requestId,
                        BluetoothGatt.GATT_FAILURE,
                        null
                    )
                } catch (e: SecurityException) {
                    reportError(e)
                }
            }
            return
        }
        if (responseNeeded) {
            try {
                sendGattResponse(
                    device,
                    requestId,
                    BluetoothGatt.GATT_SUCCESS,
                    null
                )
            } catch (e: SecurityException) {
                reportError(e)
            }
        }
    }

    override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
        val isBoundPeer = synchronized(peerLock) {
            val peerAddress = device.address
            if (peerAddress !in mtuByPeerAddress && mtuByPeerAddress.size >= MAX_TRACKED_PEERS) {
                val firstKey = mtuByPeerAddress.keys.firstOrNull()
                if (firstKey != null) {
                    mtuByPeerAddress.remove(firstKey)
                }
            }
            mtuByPeerAddress[peerAddress] = mtu
            val bound = !sessionEnded && !boundViaL2cap && currentConnection?.address == peerAddress
            if (bound) {
                negotiatedMtu = mtu
                characteristicValueSizeMemoized = 0
            }
            bound
        }
        Logger.d(TAG, "Negotiated MTU $mtu for ${device.address} (bound=$isBoundPeer)")
    }

    private var characteristicValueSizeMemoized = 0
    private val characteristicValueSize: Int
        get() = synchronized(peerLock) {
            if (characteristicValueSizeMemoized > 0) {
                return@synchronized characteristicValueSizeMemoized
            }
            var mtuSize = negotiatedMtu
            if (mtuSize == 0) {
                Logger.w(TAG, "MTU not negotiated, defaulting to 23. Performance will suffer.")
                mtuSize = 23
            }
            characteristicValueSizeMemoized = DataTransportBle.bleCalculateAttributeValueSize(mtuSize)
            characteristicValueSizeMemoized
        }

    fun drainWritingQueue() {
        Logger.d(TAG, "drainWritingQueue")
        val chunk = writingQueue.poll() ?: return
        val server = gattServer
        if (server == null && notificationSenderForTesting == null) {
            writingQueue.clear()
            return
        }
        if (chunk.size == 0) {
            Logger.d(TAG, "Chunk is length 0, shutting down GattServer in 1000ms")
            // TODO: On some devices we lose messages already sent if we don't have a delay like
            //  this. Need to properly investigate if this is a problem in our stack or the
            //  underlying BLE subsystem.
            Thread.sleep(1000)
            Logger.d(TAG, "Shutting down GattServer now")
            if (server != null) {
                try {
                    val connection = synchronized(peerLock) { currentConnection }
                    if (connection != null) {
                        server.cancelConnection(connection)
                    }
                    server.close()
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    Logger.e(TAG, "Caught Exception while shutting down", e)
                }
            }
            gattServer = null
            return
        }
        val connection = synchronized(peerLock) { currentConnection } ?: run {
            writingQueue.clear()
            return
        }
        val charServer2Client = characteristicServer2Client ?: run {
            writingQueue.clear()
            return
        }
        val isLast = chunk[0].toInt() == 0x00
        Logger.d(TAG, "Sending chunk with ${chunk.size} bytes (last=$isLast)")
        charServer2Client.setValue(chunk)
        try {
            val sent = notificationSenderForTesting?.invoke(connection, charServer2Client, chunk)
                ?: server!!.notifyCharacteristicChanged(connection, charServer2Client, false)
            if (!sent) {
                reportError(
                    IllegalStateException("Error calling notifyCharacteristicsChanged on Server2Client")
                )
                return
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            reportError(e)
            return
        }
    }

    override fun onNotificationSent(device: BluetoothDevice, status: Int) {
        Logger.d(TAG, "onNotificationSent $status for ${device.address}")
        val isBoundPeer = synchronized(peerLock) {
            !sessionEnded && !boundViaL2cap && currentConnection?.address == device.address
        }
        if (!isBoundPeer) {
            Logger.w(
                TAG,
                "Ignoring onNotificationSent for ${device.address}; not the active bound GATT peer"
            )
            return
        }
        if (status != BluetoothGatt.GATT_SUCCESS) {
            reportError(Error("Error in onNotificationSent status=$status"))
            return
        }
        drainWritingQueue()
    }

    fun sendMessage(data: ByteArray) {
        Logger.dHex(TAG, "sendMessage", ByteString(data))

        // Uses socket L2CAP when it is available
        if (l2capServer != null) {
            l2capServer!!.sendMessage(data)
            return
        }
        // Only initiate the write if no other write was outstanding.
        val queueNeedsDraining = (writingQueue.size == 0)
        if (data.size == 0) {
            // Data of length 0 is used to signal we should shut down.
            writingQueue.add(data)
        } else {
            // Also need room for the leading 0x00 or 0x01.
            //
            val maxDataSize = characteristicValueSize - 1
            var offset = 0
            do {
                val moreDataComing = offset + maxDataSize < data.size
                var size = data.size - offset
                if (size > maxDataSize) {
                    size = maxDataSize
                }
                val chunk = ByteArray(size + 1)
                chunk[0] = if (moreDataComing) 0x01.toByte() else 0x00.toByte()
                System.arraycopy(data, offset, chunk, 1, size)
                writingQueue.add(chunk)
                offset += size
            } while (offset < data.size)
        }
        if (queueNeedsDraining) {
            drainWritingQueue()
        }
    }

    fun reportPeerConnected() {
        if (listener != null && !inhibitCallbacks) {
            listener!!.onPeerConnected()
        }
    }

    fun reportPeerDisconnected() {
        if (listener != null && !inhibitCallbacks) {
            listener!!.onPeerDisconnected()
        }
    }

    fun reportMessageReceived(data: ByteArray) {
        if (listener != null && !inhibitCallbacks) {
            listener!!.onMessageReceived(data)
        }
    }

    fun reportError(error: Throwable) {
        val mappedError = if (error is SecurityException) {
            BluetoothPermissionException("Missing Bluetooth permission", error)
        } else {
            error
        }
        val l = listener
        if (l != null && !inhibitCallbacks) {
            inhibitCallbacks = true
            incomingMessage.reset()
            l.onError(mappedError)
        }
    }

    fun reportTransportSpecificSessionTermination() {
        if (listener != null && !inhibitCallbacks) {
            listener!!.onTransportSpecificSessionTermination()
        }
    }

    // When using L2CAP it doesn't support characteristics notification
    fun supportsTransportSpecificTerminationMessage(): Boolean {
        return !usingL2CAP
    }

    fun sendTransportSpecificTermination() {
        val server = gattServer ?: return
        val connection = synchronized(peerLock) { currentConnection } ?: return
        val charState = characteristicState ?: return
        val terminationCode = byteArrayOf(0x02.toByte())
        charState.setValue(terminationCode)
        try {
            if (!server.notifyCharacteristicChanged(connection, charState, false)) {
                reportError(
                    IllegalStateException("Error calling notifyCharacteristicsChanged on State")
                )
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            reportError(e)
        }
    }

    internal interface Listener {
        fun onPeerConnected()
        fun onPeerDisconnected()
        fun onMessageReceived(data: ByteArray)
        fun onTransportSpecificSessionTermination()
        fun onError(error: Throwable)
    }

    companion object {
        private const val TAG = "GattServer"
        private const val MAX_GATT_MESSAGE_BYTES = 16 * 1024 * 1024
        private const val MAX_TRACKED_PEERS = 64
    }
}
