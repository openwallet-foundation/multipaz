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

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodBle
import org.multipaz.mdoc.transport.BluetoothPermissionException
import org.multipaz.util.Logger
import org.multipaz.util.toJavaUuid
import java.util.UUID

/**
 * BLE data transport implementation conforming to ISO 18013-5 mdoc
 * peripheral server mode.
 */
class DataTransportBlePeripheralServerMode(
    context: Context,
    role: Role,
    connectionMethod: MdocConnectionMethodBle,
    options: DataTransportOptions
) : DataTransportBle(context, role, connectionMethod, options) {
    private var characteristicStateUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
    private var characteristicClient2ServerUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
    private var characteristicServer2ClientUuid = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")

    // Note: Ident UUID not used in peripheral server mode
    /**
     * In _mdoc peripheral server mode_ the _mdoc_ acts as the GATT server and the _mdoc reader_ acts as the
     * GATT client. According to ISO 18013-5 Table A.1 this means that in _mdoc peripheral server mode_
     * the GATT server (for the _mdoc_) should advertise
     * UUID 0000000A-A123-48CE896B-4C76973373E6 and the GATT client (for the _mdoc reader_) should
     * connect to that UUID.
     */
    private var characteristicL2CAPUuidMdoc = UUID.fromString("0000000a-a123-48ce-896b-4c76973373e6")
    private var bluetoothManager: BluetoothManager? = null
    private var bluetoothLeAdvertiser: BluetoothLeAdvertiser? = null
    private var gattClient: GattClient? = null
    private var scanner: BluetoothLeScanner? = null
    private var encodedEDeviceKeyBytes: ByteArray? = null
    private var timeScanningStartedMillis: Long = 0

    /**
     * Callback to receive information about the advertisement process.
     */
    private var advertiseCallback: AdvertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {}
        override fun onStartFailure(errorCode: Int) {
            reportError(
                mapBluetoothNullOrError(
                    bluetoothManager?.adapter,
                    "BLE advertise failed with error code $errorCode",
                )
            )
        }
    }

    // a flag to prevent multiple GattClient connects which cause to multiple
    // new GattClient instances and to crashes
    // https://stackoverflow.com/a/38276808/4940838
    private var isConnecting = false

    private var scanCallback: ScanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            Logger.d(TAG, "onScanCallback: callbackType=$callbackType result=$result")
            // if we already scanned and connect to device we don't want to
            // reconnect to another GattClient instance.
            if (isConnecting) {
                return
            }
            isConnecting = true
            scanningTimeMillis = System.currentTimeMillis() - timeScanningStartedMillis
            Logger.i(TAG, "Scanned for $scanningTimeMillis" + " milliseconds. "
                        + "Connecting to device with address ${result.device.address}")
            val currentScanner = scanner
            if (currentScanner != null) {
                scanner = null
                Logger.d(TAG, "Stopped scanning for UUID $serviceUuid")
                try {
                    currentScanner.stopScan(this)
                } catch (e: SecurityException) {
                    reportError(
                        BluetoothPermissionException("Missing Bluetooth permission to stop BLE scan", e)
                    )
                    return
                } catch (e: IllegalStateException) {
                    reportError(
                        mapBluetoothNullOrError(bluetoothManager?.adapter, "Failed to stop BLE scan", e)
                    )
                    return
                }
            }
            connectToDevice(result.device)
            // TODO: Investigate. When testing with Reader C (which is on iOS) we get two callbacks
            //  and thus a NullPointerException when calling stopScan().
        }

        override fun onBatchScanResults(results: List<ScanResult>) {
            Logger.w(TAG, "Ignoring unexpected onBatchScanResults")
        }

        override fun onScanFailed(errorCode: Int) {
            reportError(
                mapBluetoothNullOrError(
                    bluetoothManager?.adapter,
                    "BLE scan failed with error code $errorCode",
                )
            )
        }
    }
    
    private var gattServer: GattServer? = null
    
    private fun connectToDevice(device: BluetoothDevice) {
        reportConnecting()
        connectGatt(device)
    }

    private fun connectGatt(device: BluetoothDevice) {
        var characteristicL2CAPUuid: UUID? = null
        if (options.bleUseL2CAP) {
            characteristicL2CAPUuid = characteristicL2CAPUuidMdoc
        }
        gattClient = GattClient(
            context,
            serviceUuid!!.toJavaUuid(), encodedEDeviceKeyBytes,
            characteristicStateUuid, characteristicClient2ServerUuid,
            characteristicServer2ClientUuid, null,
            characteristicL2CAPUuid
        )
        gattClient!!.listener = object : GattClient.Listener {
            override fun onPeerConnected() {
                reportConnected()
            }

            override fun onPeerDisconnected() {
                if (gattClient != null) {
                    gattClient!!.listener = null
                    gattClient!!.disconnect()
                    gattClient = null
                }
                reportDisconnected()
            }

            override fun onMessageReceived(data: ByteArray) {
                reportMessageReceived(data)
            }

            override fun onTransportSpecificSessionTermination() {
                reportTransportSpecificSessionTermination()
            }

            override fun onError(error: Throwable) {
                reportError(error)
            }
        }
        gattClient!!.clearCache = options.bleClearCache
        gattClient!!.connect(device)
    }

    override fun setEDeviceKeyBytes(encodedEDeviceKeyBytes: ByteArray) {
        this.encodedEDeviceKeyBytes = encodedEDeviceKeyBytes
    }

    private fun connectAsMdoc(bluetoothManager: BluetoothManager, bluetoothAdapter: BluetoothAdapter) {
        this.bluetoothManager = bluetoothManager

        // TODO: It would be nice if we got get the MAC address that will be assigned to
        //  this advertisement so we can send it to the mDL reader, out of band. Android
        //  currently doesn't have any APIs to do this but it's possible this could be
        //  added without violating the security/privacy goals behind removing identifiers.
        //
        var characteristicL2CAPUuid: UUID? = null
        if (options.bleUseL2CAP) {
            characteristicL2CAPUuid = characteristicL2CAPUuidMdoc
        }
        gattServer = GattServer(
            context, bluetoothManager, serviceUuid!!.toJavaUuid(),
            encodedEDeviceKeyBytes,
            characteristicStateUuid, characteristicClient2ServerUuid,
            characteristicServer2ClientUuid, null,
            characteristicL2CAPUuid
        )
        gattServer!!.listener = object : GattServer.Listener {
            override fun onPeerConnected() {
                Logger.d(TAG, "onPeerConnected")
                reportConnected()
                // No need to advertise anymore since we now have a client...
                val currentAdvertiser = bluetoothLeAdvertiser
                if (currentAdvertiser != null) {
                    bluetoothLeAdvertiser = null
                    Logger.d(TAG, "Stopping advertising UUID $serviceUuid")
                    try {
                        currentAdvertiser.stopAdvertising(advertiseCallback)
                    } catch (e: SecurityException) {
                        reportError(
                            BluetoothPermissionException(
                                "Missing Bluetooth permission to stop BLE advertising",
                                e,
                            )
                        )
                    } catch (e: IllegalStateException) {
                        reportError(
                            mapBluetoothNullOrError(
                                bluetoothAdapter,
                                "Failed to stop BLE advertising",
                                e,
                            )
                        )
                    }
                }
            }

            override fun onPeerDisconnected() {
                Logger.d(TAG, "onPeerDisconnected")
                reportDisconnected()
            }

            override fun onMessageReceived(data: ByteArray) {
                Logger.d(TAG, "onMessageReceived")
                reportMessageReceived(data)
            }

            override fun onTransportSpecificSessionTermination() {
                Logger.d(TAG, "onTransportSpecificSessionTermination")
                reportTransportSpecificSessionTermination()
            }

            override fun onError(error: Throwable) {
                Logger.d(TAG, "onError", error)
                reportError(error)
            }
        }
        val server = gattServer!!
        if (!server.start()) {
            gattServer?.let {
                gattServer = null
                it.listener = null
                it.stop()
            }
            return
        }
        val currentAdvertiser = try {
            bluetoothAdapter.bluetoothLeAdvertiser
        } catch (e: SecurityException) {
            gattServer?.let {
                gattServer = null
                it.listener = null
                it.stop()
            }
            reportError(
                BluetoothPermissionException("Missing Bluetooth permission to access BLE advertiser", e)
            )
            return
        }
        bluetoothLeAdvertiser = currentAdvertiser
        if (currentAdvertiser == null) {
            gattServer?.let {
                gattServer = null
                it.listener = null
                it.stop()
            }
            reportError(
                mapBluetoothNullOrError(bluetoothAdapter, "Failed to create BLE advertiser")
            )
        } else {
            val settings = AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setConnectable(true)
                .setTimeout(0)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                .build()
            val data = AdvertiseData.Builder()
                .setIncludeTxPowerLevel(false)
                .addServiceUuid(ParcelUuid(serviceUuid!!.toJavaUuid()))
                .build()
            Logger.d(TAG, "Started advertising UUID $serviceUuid")
            try {
                currentAdvertiser.startAdvertising(settings, data, advertiseCallback)
            } catch (e: SecurityException) {
                bluetoothLeAdvertiser = null
                gattServer?.let {
                    gattServer = null
                    it.listener = null
                    it.stop()
                }
                reportError(
                    BluetoothPermissionException("Missing Bluetooth permission to start BLE advertising", e)
                )
            } catch (e: IllegalStateException) {
                bluetoothLeAdvertiser = null
                gattServer?.let {
                    gattServer = null
                    it.listener = null
                    it.stop()
                }
                reportError(
                    mapBluetoothNullOrError(bluetoothAdapter, "Failed to start BLE advertising", e)
                )
            }
        }
    }

    private fun connectAsMdocReader(
        bluetoothManager: BluetoothManager,
        bluetoothAdapter: BluetoothAdapter,
    ) {
        this.bluetoothManager = bluetoothManager
        val macAddress = connectionMethod.peripheralServerModeMacAddress
        if (macAddress != null) {
            Logger.i(TAG, "MAC address provided, no scanning needed")
            val device = try {
                bluetoothAdapter.getRemoteDevice(macAddress.toByteArray())
            } catch (e: SecurityException) {
                reportError(
                    BluetoothPermissionException("Missing Bluetooth permission to get remote device", e)
                )
                return
            }
            connectToDevice(device)
            return
        }
        val currentScanner = try {
            bluetoothAdapter.bluetoothLeScanner
        } catch (e: SecurityException) {
            reportError(
                BluetoothPermissionException("Missing Bluetooth permission to access BLE scanner", e)
            )
            return
        }
        if (currentScanner == null) {
            reportError(mapBluetoothNullOrError(bluetoothAdapter, "BLE scanner is not available"))
            return
        }
        // Start scanning...
        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(serviceUuid!!.toJavaUuid()))
            .build()
        val settings = ScanSettings.Builder()
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        timeScanningStartedMillis = System.currentTimeMillis()
        Logger.d(TAG, "Started scanning for UUID $serviceUuid")
        scanner = currentScanner
        val filterList: MutableList<ScanFilter> = ArrayList()
        filterList.add(filter)
        try {
            currentScanner.startScan(filterList, settings, scanCallback)
        } catch (e: SecurityException) {
            scanner = null
            reportError(
                BluetoothPermissionException("Missing Bluetooth permission to start BLE scan", e)
            )
        } catch (e: IllegalStateException) {
            scanner = null
            reportError(mapBluetoothNullOrError(bluetoothAdapter, "Failed to start BLE scan", e))
        }
    }

    override fun connect() {
        val handles = requireEnabledBluetooth() ?: return
        if (role === Role.MDOC) {
            connectAsMdoc(handles.manager, handles.adapter)
        } else {
            connectAsMdocReader(handles.manager, handles.adapter)
        }
    }

    override fun close() {
        inhibitCallbacks()
        val currentAdvertiser = bluetoothLeAdvertiser
        if (currentAdvertiser != null) {
            bluetoothLeAdvertiser = null
            Logger.d(TAG, "Stopping advertising UUID $serviceUuid")
            try {
                currentAdvertiser.stopAdvertising(advertiseCallback)
            } catch (e: SecurityException) {
                Logger.e(TAG, "Caught SecurityException while shutting down: $e")
            } catch (e: IllegalStateException) {
                Logger.e(TAG, "Caught IllegalStateException while shutting down: $e")
            }
        }
        val currentGattServer = gattServer
        if (currentGattServer != null) {
            gattServer = null
            currentGattServer.listener = null
            currentGattServer.stop()
        }
        val currentScanner = scanner
        if (currentScanner != null) {
            scanner = null
            try {
                currentScanner.stopScan(scanCallback)
            } catch (e: SecurityException) {
                Logger.e(TAG, "Caught SecurityException while shutting down: $e")
            } catch (e: IllegalStateException) {
                Logger.e(TAG, "Caught IllegalStateException while shutting down: $e")
            }
        }
        if (gattClient != null) {
            gattClient!!.listener = null
            gattClient!!.disconnect()
            gattClient = null
        }
    }

    override fun sendMessage(data: ByteArray) {
        require(data.size != 0) { "Data to send cannot be empty" }
        if (gattServer != null) {
            gattServer!!.sendMessage(data)
        } else if (gattClient != null) {
            gattClient!!.sendMessage(data)
        }
    }

    override fun sendTransportSpecificTerminationMessage() {
        if (gattServer == null) {
            if (gattClient == null) {
                reportError(Error("Transport-specific termination not available"))
                return
            }
            gattClient!!.sendTransportSpecificTermination()
            return
        }
        gattServer!!.sendTransportSpecificTermination()
    }

    override fun supportsTransportSpecificTerminationMessage(): Boolean {
        if (gattServer != null) {
            return gattServer!!.supportsTransportSpecificTerminationMessage()
        } else if (gattClient != null) {
            return gattClient!!.supportsTransportSpecificTerminationMessage()
        }
        return false
    }

    companion object {
        private const val TAG = "DataTransportBlePSM" // limit to <= 23 chars
    }
}
