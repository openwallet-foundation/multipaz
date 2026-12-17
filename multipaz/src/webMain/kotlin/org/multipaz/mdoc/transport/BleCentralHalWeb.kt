@file:OptIn(ExperimentalWasmJsInterop::class)

package org.multipaz.mdoc.transport

import js.typedarrays.Uint8Array
import js.typedarrays.toByteArray
import js.typedarrays.toUint8Array
import kotlinx.io.bytestring.ByteString
import org.multipaz.util.Logger
import org.multipaz.util.UUID
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.JsString
import kotlin.js.js
import kotlin.js.toJsString
import kotlin.js.unsafeCast
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

internal external interface JsBluetooth : JsAny {
    fun requestDevice(options: JsAny): JsAny
}

internal external interface JsBluetoothDevice : JsAny {
    val id: String
    val name: String?
    val gatt: JsBluetoothRemoteGATTServer?
}

internal external interface JsBluetoothRemoteGATTServer : JsAny {
    val connected: Boolean
    fun connect(): JsAny
    fun disconnect()
    fun getPrimaryService(service: String): JsAny
}

internal external interface JsBluetoothRemoteGATTService : JsAny {
    val uuid: String
    fun getCharacteristic(characteristic: String): JsAny
}

internal external interface JsBluetoothCharacteristicProperties : JsAny {
    val read: Boolean
    val writeWithoutResponse: Boolean
    val write: Boolean
    val notify: Boolean
    val indicate: Boolean
}

internal external interface JsBluetoothRemoteGATTCharacteristic : JsAny {
    val uuid: String
    val properties: JsBluetoothCharacteristicProperties
    fun readValue(): JsAny
    fun startNotifications(): JsAny
    fun stopNotifications(): JsAny
    fun writeValueWithoutResponse(value: Uint8Array<*>): JsAny
    fun writeValueWithResponse(value: Uint8Array<*>): JsAny
    fun writeValue(value: Uint8Array<*>): JsAny
}

internal fun jsGetNavigatorBluetooth(): JsBluetooth? =
    js("(typeof navigator !== 'undefined' && navigator.bluetooth) ? navigator.bluetooth : null")

private fun jsBuildRequestDeviceOptions(serviceUuid: JsString): JsAny =
    js("({ filters: [{ services: [serviceUuid] }] })")

private fun jsPromiseThen(
    promise: JsAny,
    onFulfilled: (JsAny?) -> Unit,
    onRejected: (JsAny?) -> Unit,
): Unit = js("Promise.resolve(promise).then(onFulfilled, onRejected)")

private fun jsAttachEventListener(
    target: JsAny,
    type: JsString,
    handler: (JsAny) -> Unit,
): JsAny = js("(function() { var fn = function(e) { handler(e); }; target.addEventListener(type, fn); return fn; })()")

private fun jsDetachEventListener(
    target: JsAny,
    type: JsString,
    jsFn: JsAny,
): Unit = js("target.removeEventListener(type, jsFn)")

private fun jsGetEventTargetValue(event: JsAny): JsAny? =
    js("(event && event.target && event.target.value) ? event.target.value : null")

private fun jsDataViewToUint8Array(dataView: JsAny): Uint8Array<*> =
    js("(dataView instanceof ArrayBuffer) ? new Uint8Array(dataView) : new Uint8Array(dataView.buffer, dataView.byteOffset || 0, dataView.byteLength)")

private fun jsGetErrorName(err: JsAny?): JsString =
    js("String((err && err.name) ? err.name : '')")

private fun jsGetErrorMessage(err: JsAny?): JsString =
    js("String((err && err.message) ? err.message : (err !== undefined && err !== null ? err : 'Unknown Web Bluetooth error'))")

private fun jsHasFunction(target: JsAny, name: JsString): Boolean =
    js("typeof target[name] === 'function'")

/**
 * Default maximum GATT write size per chunk when using Web Bluetooth.
 *
 * Web Bluetooth does not expose the negotiated ATT MTU and caps characteristic writes at
 * [MAX_WEB_BLE_WRITE_SIZE] bytes. 180 bytes balances throughput with broad OS Bluetooth stack
 * compatibility, and can be lowered to [MIN_WEB_BLE_WRITE_SIZE] (20) if an adapter falls back to
 * the minimum 23-byte ATT MTU.
 */
const val DEFAULT_WEB_BLE_MAX_WRITE_SIZE: Int = 180

/** Minimum ISO/IEC 18013-5 BLE GATT characteristic payload size (23-byte ATT MTU minus 3-byte ATT header). */
const val MIN_WEB_BLE_WRITE_SIZE: Int = 20

/** Maximum GATT characteristic value size permitted by the Web Bluetooth specification. */
const val MAX_WEB_BLE_WRITE_SIZE: Int = 512

internal val DEFAULT_WEB_BLE_DISCONNECT_DELAY: Duration = 2.seconds

internal val webGattDeferredCloseCoordinator = DeferredCloseCoordinator(
    tag = "BleCentralHalWeb",
    delayDuration = DEFAULT_WEB_BLE_DISCONNECT_DELAY,
)

/**
 * Returns `true` if the current browser exposes the Web Bluetooth API (`navigator.bluetooth`).
 *
 * @return `true` if `navigator.bluetooth` is available, `false` otherwise.
 */
fun isWebBluetoothAvailable(): Boolean = jsGetNavigatorBluetooth() != null

/**
 * Web Bluetooth (`navigator.bluetooth`) implementation of [BleCentralHal].
 *
 * Supports BLE GATT Central client operations ([MdocConnectionMethod.Ble.GattPeripheral] as
 * [MdocRole.MDOC_READER], and [MdocConnectionMethod.Ble.GattCentral] as [MdocRole.MDOC]);
 * Web Bluetooth does not provide BLE L2CAP CoC or GATT Server APIs.
 */
internal class BleCentralHalWeb(
    private val maxWriteSize: Int = DEFAULT_WEB_BLE_MAX_WRITE_SIZE,
    private val bluetoothProvider: () -> JsBluetooth? = ::jsGetNavigatorBluetooth,
    private val deferredCloseCoordinator: DeferredCloseCoordinator? = webGattDeferredCloseCoordinator,
) : BleCentralHal {
    companion object {
        private const val TAG = "BleCentralHalWeb"
    }

    init {
        require(maxWriteSize in MIN_WEB_BLE_WRITE_SIZE..MAX_WEB_BLE_WRITE_SIZE) {
            "maxWriteSize must be in $MIN_WEB_BLE_WRITE_SIZE..$MAX_WEB_BLE_WRITE_SIZE, got $maxWriteSize"
        }
        deferredCloseCoordinator?.flushNow("init")
    }

    private lateinit var callback: BleCentralHal.Callback
    private var isClosed = false
    private var gracefulShutdown = false
    private var device: JsBluetoothDevice? = null
    private var gattServer: JsBluetoothRemoteGATTServer? = null
    private var primaryService: JsBluetoothRemoteGATTService? = null
    private val characteristicsByUuid = mutableMapOf<UUID, JsBluetoothRemoteGATTCharacteristic>()
    private val notificationListenerTokens = mutableMapOf<UUID, JsAny>()
    private var disconnectListenerToken: JsAny? = null

    override val isConnected: Boolean
        get() = !isClosed && (gattServer?.connected == true || device?.gatt?.connected == true)

    override fun setCallback(callback: BleCentralHal.Callback) {
        this.callback = callback
    }

    override fun waitForPowerOn() {
        if (isClosed) return
        val bt = try {
            bluetoothProvider()
        } catch (e: Throwable) {
            callback.onPowerOn(IllegalStateException("Failed accessing navigator.bluetooth: ${e.message}", e))
            return
        }
        if (bt == null) {
            callback.onPowerOn(
                IllegalStateException(
                    "Web Bluetooth (navigator.bluetooth) is not available in this browser or context. " +
                        "Use a Chromium-based browser over HTTPS or localhost."
                )
            )
            return
        }
        // Complete synchronously without yielding to a microtask so the subsequent startScan()
        // executes within the same transient user activation gesture required by requestDevice().
        callback.onPowerOn(null)
    }

    override fun startScan(serviceUuid: UUID) {
        if (isClosed) return
        val bt = try {
            bluetoothProvider()
        } catch (e: Throwable) {
            callback.onScanFailed(IllegalStateException("Failed accessing navigator.bluetooth: ${e.message}", e))
            return
        }
        if (bt == null) {
            callback.onScanFailed(IllegalStateException("Web Bluetooth is not available"))
            return
        }
        val normalizedUuid = serviceUuid.toString().lowercase()
        val promise = try {
            bt.requestDevice(jsBuildRequestDeviceOptions(normalizedUuid.toJsString()))
        } catch (e: Throwable) {
            if (!isClosed) {
                callback.onScanFailed(IllegalStateException("Bluetooth device chooser failed: ${e.message}", e))
            }
            return
        }
        jsPromiseThen(
            promise = promise,
            onFulfilled = { resolved ->
                if (isClosed) return@jsPromiseThen
                if (resolved == null) {
                    callback.onScanFailed(IllegalStateException("navigator.bluetooth.requestDevice() returned null"))
                    return@jsPromiseThen
                }
                val selectedDevice = resolved.unsafeCast<JsBluetoothDevice>()
                detachDisconnectListener()
                device = selectedDevice
                disconnectListenerToken = jsAttachEventListener(
                    target = selectedDevice,
                    type = "gattserverdisconnected".toJsString(),
                ) {
                    if (!isClosed) {
                        callback.onDisconnected()
                    }
                }
                callback.onPeripheralDiscovered()
            },
            onRejected = { err ->
                if (isClosed) return@jsPromiseThen
                val errName = jsGetErrorName(err).toString()
                val errMsg = jsGetErrorMessage(err).toString()
                val readable = when (errName) {
                    "NotFoundError" -> "Bluetooth chooser cancelled or no device advertising $normalizedUuid was found ($errMsg)"
                    "SecurityError" -> "Web Bluetooth requestDevice() blocked — must be triggered directly from a user click ($errMsg)"
                    else -> "Bluetooth requestDevice() failed ($errName): $errMsg"
                }
                callback.onScanFailed(IllegalStateException(readable))
            },
        )
    }

    override fun stopScan() {
        // navigator.bluetooth.requestDevice() manages chooser lifetime itself.
    }

    override fun onScanStoppedAfterDiscovery() {
        // Nothing to tear down on Web Bluetooth after device selection.
    }

    override fun connectToPeripheral() {
        if (isClosed) return
        val dev = device
        val gatt = dev?.gatt
        if (dev == null || gatt == null) {
            callback.onDisconnected()
            return
        }
        gattServer = null
        primaryService = null
        characteristicsByUuid.clear()
        val promise = try {
            gatt.connect()
        } catch (e: Throwable) {
            Logger.w(TAG, "gatt.connect() threw synchronously", e)
            if (!isClosed) callback.onDisconnected()
            return
        }
        jsPromiseThen(
            promise = promise,
            onFulfilled = { resolved ->
                val server = resolved?.unsafeCast<JsBluetoothRemoteGATTServer>() ?: gatt
                if (isClosed) {
                    try {
                        server.disconnect()
                    } catch (_: Throwable) {
                    }
                    return@jsPromiseThen
                }
                gattServer = server
                callback.onConnected()
            },
            onRejected = { err ->
                if (isClosed) return@jsPromiseThen
                Logger.w(TAG, "gatt.connect() rejected: ${jsGetErrorName(err)} ${jsGetErrorMessage(err)}")
                callback.onDisconnected()
            },
        )
    }

    override fun requestMtu(mtu: Int) {
        if (isClosed) return
        // Web Bluetooth does not expose ATT MTU negotiation; report configured payload cap + 3 ATT header bytes.
        callback.onMtuChanged(maxWriteSize + 3, null)
    }

    override fun discoverServices(serviceUuid: UUID) {
        if (isClosed) return
        val server = gattServer ?: device?.gatt
        if (server == null) {
            callback.onServicesDiscovered(false, IllegalStateException("GATT server is not connected"))
            return
        }
        val normalizedUuid = serviceUuid.toString().lowercase()
        val promise = try {
            server.getPrimaryService(normalizedUuid)
        } catch (e: Throwable) {
            if (!isClosed) {
                callback.onServicesDiscovered(false, IllegalStateException("getPrimaryService($normalizedUuid) failed", e))
            }
            return
        }
        jsPromiseThen(
            promise = promise,
            onFulfilled = { resolved ->
                if (isClosed) return@jsPromiseThen
                if (resolved == null) {
                    callback.onServicesDiscovered(false, IllegalStateException("Service $normalizedUuid not found"))
                    return@jsPromiseThen
                }
                primaryService = resolved.unsafeCast<JsBluetoothRemoteGATTService>()
                callback.onServicesDiscovered(true, null)
            },
            onRejected = { err ->
                if (isClosed) return@jsPromiseThen
                val msg = "${jsGetErrorName(err)}: ${jsGetErrorMessage(err)}"
                callback.onServicesDiscovered(
                    false,
                    IllegalStateException("getPrimaryService($normalizedUuid) failed: $msg")
                )
            },
        )
    }

    override fun discoverCharacteristics(
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?,
    ) {
        if (isClosed) return
        val service = primaryService
        if (service == null) {
            callback.onCharacteristicsDiscovered(
                maxWriteSize = null,
                hasL2capCharacteristic = false,
                error = IllegalStateException("Primary GATT service has not been discovered"),
                hasIdentCharacteristic = false,
            )
            return
        }

        characteristicsByUuid.clear()
        val requiredUuids = listOf(
            stateCharacteristicUuid,
            client2ServerCharacteristicUuid,
            server2ClientCharacteristicUuid,
        )

        fun fetchRequired(index: Int) {
            if (isClosed) return
            if (index >= requiredUuids.size) {
                if (identCharacteristicUuid != null) {
                    val identNorm = identCharacteristicUuid.toString().lowercase()
                    val identPromise = try {
                        service.getCharacteristic(identNorm)
                    } catch (_: Throwable) {
                        callback.onCharacteristicsDiscovered(
                            maxWriteSize = maxWriteSize,
                            hasL2capCharacteristic = false,
                            error = null,
                            hasIdentCharacteristic = false,
                        )
                        return
                    }
                    jsPromiseThen(
                        promise = identPromise,
                        onFulfilled = { resolved ->
                            if (isClosed) return@jsPromiseThen
                            if (resolved != null) {
                                characteristicsByUuid[identCharacteristicUuid] =
                                    resolved.unsafeCast<JsBluetoothRemoteGATTCharacteristic>()
                            }
                            callback.onCharacteristicsDiscovered(
                                maxWriteSize = maxWriteSize,
                                hasL2capCharacteristic = false,
                                error = null,
                                hasIdentCharacteristic = resolved != null,
                            )
                        },
                        onRejected = { _ ->
                            if (isClosed) return@jsPromiseThen
                            // Optional Ident characteristic omitted by peripheral.
                            callback.onCharacteristicsDiscovered(
                                maxWriteSize = maxWriteSize,
                                hasL2capCharacteristic = false,
                                error = null,
                                hasIdentCharacteristic = false,
                            )
                        },
                    )
                } else {
                    // Web Bluetooth does not support BLE L2CAP CoC; ignore l2capCharacteristicUuid.
                    callback.onCharacteristicsDiscovered(
                        maxWriteSize = maxWriteSize,
                        hasL2capCharacteristic = false,
                        error = null,
                        hasIdentCharacteristic = false,
                    )
                }
                return
            }

            val uuid = requiredUuids[index]
            val normUuid = uuid.toString().lowercase()
            val promise = try {
                service.getCharacteristic(normUuid)
            } catch (e: Throwable) {
                if (!isClosed) {
                    callback.onCharacteristicsDiscovered(
                        maxWriteSize = null,
                        hasL2capCharacteristic = false,
                        error = IllegalStateException("getCharacteristic($normUuid) failed", e),
                        hasIdentCharacteristic = false,
                    )
                }
                return
            }
            jsPromiseThen(
                promise = promise,
                onFulfilled = { resolved ->
                    if (isClosed) return@jsPromiseThen
                    if (resolved == null) {
                        callback.onCharacteristicsDiscovered(
                            maxWriteSize = null,
                            hasL2capCharacteristic = false,
                            error = IllegalStateException("Characteristic $normUuid not found"),
                            hasIdentCharacteristic = false,
                        )
                        return@jsPromiseThen
                    }
                    characteristicsByUuid[uuid] = resolved.unsafeCast<JsBluetoothRemoteGATTCharacteristic>()
                    fetchRequired(index + 1)
                },
                onRejected = { err ->
                    if (isClosed) return@jsPromiseThen
                    val msg = "${jsGetErrorName(err)}: ${jsGetErrorMessage(err)}"
                    callback.onCharacteristicsDiscovered(
                        maxWriteSize = null,
                        hasL2capCharacteristic = false,
                        error = IllegalStateException("getCharacteristic($normUuid) failed: $msg"),
                        hasIdentCharacteristic = false,
                    )
                },
            )
        }

        fetchRequired(0)
    }

    override fun readCharacteristic(uuid: UUID) {
        if (isClosed) return
        val characteristic = characteristicsByUuid[uuid]
        if (characteristic == null) {
            callback.onCharacteristicRead(uuid, null, IllegalStateException("Characteristic $uuid not discovered"))
            return
        }
        val promise = try {
            characteristic.readValue()
        } catch (e: Throwable) {
            if (!isClosed) {
                callback.onCharacteristicRead(uuid, null, IllegalStateException("readValue($uuid) failed", e))
            }
            return
        }
        jsPromiseThen(
            promise = promise,
            onFulfilled = { resolved ->
                if (isClosed) return@jsPromiseThen
                if (resolved == null) {
                    callback.onCharacteristicRead(uuid, null, IllegalStateException("readValue($uuid) returned null"))
                    return@jsPromiseThen
                }
                val bytes = jsDataViewToUint8Array(resolved).toByteArray().wrapAsByteStringUnsafe()
                callback.onCharacteristicRead(uuid, bytes, null)
            },
            onRejected = { err ->
                if (isClosed) return@jsPromiseThen
                val msg = "${jsGetErrorName(err)}: ${jsGetErrorMessage(err)}"
                callback.onCharacteristicRead(uuid, null, IllegalStateException("readValue($uuid) failed: $msg"))
            },
        )
    }

    override fun enableNotifications(characteristicUuid: UUID) {
        if (isClosed) return
        val characteristic = characteristicsByUuid[characteristicUuid]
        if (characteristic == null) {
            callback.onDescriptorWrite(
                characteristicUuid,
                IllegalStateException("Characteristic $characteristicUuid not discovered")
            )
            return
        }

        notificationListenerTokens.remove(characteristicUuid)?.let { existingToken ->
            try {
                jsDetachEventListener(characteristic, "characteristicvaluechanged".toJsString(), existingToken)
            } catch (_: Throwable) {
            }
        }

        // Attach event listener BEFORE startNotifications() resolves so early packets are never dropped.
        val listenerToken = jsAttachEventListener(
            target = characteristic,
            type = "characteristicvaluechanged".toJsString(),
        ) { event ->
            if (isClosed) return@jsAttachEventListener
            val valueView = jsGetEventTargetValue(event) ?: return@jsAttachEventListener
            val bytes = jsDataViewToUint8Array(valueView).toByteArray().wrapAsByteStringUnsafe()
            callback.onCharacteristicChanged(characteristicUuid, bytes)
        }
        notificationListenerTokens[characteristicUuid] = listenerToken

        val promise = try {
            characteristic.startNotifications()
        } catch (e: Throwable) {
            notificationListenerTokens.remove(characteristicUuid)
            try {
                jsDetachEventListener(characteristic, "characteristicvaluechanged".toJsString(), listenerToken)
            } catch (_: Throwable) {
            }
            if (!isClosed) {
                callback.onDescriptorWrite(
                    characteristicUuid,
                    IllegalStateException("startNotifications($characteristicUuid) failed", e)
                )
            }
            return
        }

        jsPromiseThen(
            promise = promise,
            onFulfilled = { _ ->
                if (isClosed) return@jsPromiseThen
                callback.onDescriptorWrite(characteristicUuid, null)
            },
            onRejected = { err ->
                notificationListenerTokens.remove(characteristicUuid)
                try {
                    jsDetachEventListener(characteristic, "characteristicvaluechanged".toJsString(), listenerToken)
                } catch (_: Throwable) {
                }
                if (isClosed) return@jsPromiseThen
                val msg = "${jsGetErrorName(err)}: ${jsGetErrorMessage(err)}"
                callback.onDescriptorWrite(
                    characteristicUuid,
                    IllegalStateException("startNotifications($characteristicUuid) failed: $msg")
                )
            },
        )
    }

    override fun writeCharacteristic(uuid: UUID, value: ByteString) {
        if (isClosed) return
        val characteristic = characteristicsByUuid[uuid]
        if (characteristic == null) {
            callback.onCharacteristicWrite(uuid, IllegalStateException("Characteristic $uuid not discovered"))
            return
        }
        val payload = value.withUnsafeByteArray { it.toUint8Array() }
        val props = characteristic.properties
        val promise = try {
            when {
                props.writeWithoutResponse && jsHasFunction(characteristic, "writeValueWithoutResponse".toJsString()) ->
                    characteristic.writeValueWithoutResponse(payload)
                props.write && jsHasFunction(characteristic, "writeValueWithResponse".toJsString()) ->
                    characteristic.writeValueWithResponse(payload)
                jsHasFunction(characteristic, "writeValueWithoutResponse".toJsString()) ->
                    characteristic.writeValueWithoutResponse(payload)
                jsHasFunction(characteristic, "writeValueWithResponse".toJsString()) ->
                    characteristic.writeValueWithResponse(payload)
                jsHasFunction(characteristic, "writeValue".toJsString()) ->
                    characteristic.writeValue(payload)
                else -> throw UnsupportedOperationException("Characteristic $uuid does not expose a writable API")
            }
        } catch (e: Throwable) {
            if (!isClosed) {
                callback.onCharacteristicWrite(uuid, IllegalStateException("writeCharacteristic($uuid) failed", e))
            }
            return
        }
        jsPromiseThen(
            promise = promise,
            onFulfilled = { _ ->
                if (isClosed) return@jsPromiseThen
                callback.onCharacteristicWrite(uuid, null)
            },
            onRejected = { err ->
                if (isClosed) return@jsPromiseThen
                val errName = jsGetErrorName(err).toString()
                val errMsg = jsGetErrorMessage(err).toString()
                val hint = if (value.size > MIN_WEB_BLE_WRITE_SIZE) {
                    " (chunk size=${value.size}; try lowering maxWriteSize if the OS negotiated a smaller ATT MTU)"
                } else {
                    ""
                }
                callback.onCharacteristicWrite(
                    uuid,
                    IllegalStateException("writeCharacteristic($uuid) failed ($errName): $errMsg$hint")
                )
            },
        )
    }

    override fun connectL2cap(psm: Int) {
        if (isClosed) return
        callback.onL2capConnected(null, UnsupportedOperationException("BLE L2CAP is not supported by Web Bluetooth"))
    }

    override fun closeConnectedL2capAttempt() {
        // Not applicable on Web Bluetooth.
    }

    private fun detachDisconnectListener() {
        val dev = device
        val token = disconnectListenerToken
        disconnectListenerToken = null
        if (dev != null && token != null) {
            try {
                jsDetachEventListener(dev, "gattserverdisconnected".toJsString(), token)
            } catch (_: Throwable) {
            }
        }
    }

    override suspend fun shutdown() {
        gracefulShutdown = true
    }

    override fun close() {
        if (isClosed) return
        isClosed = true

        notificationListenerTokens.forEach { (uuid, token) ->
            val char = characteristicsByUuid[uuid]
            if (char != null) {
                try {
                    jsDetachEventListener(char, "characteristicvaluechanged".toJsString(), token)
                } catch (_: Throwable) {
                }
            }
        }
        notificationListenerTokens.clear()

        detachDisconnectListener()

        val devToKeepAlive = device
        val serverToDisconnect = gattServer ?: device?.gatt

        characteristicsByUuid.clear()
        primaryService = null
        gattServer = null
        device = null

        if (serverToDisconnect != null) {
            val disconnectAction: () -> Unit = {
                // Retain devToKeepAlive alongside serverToDisconnect until teardown completes.
                @Suppress("UNUSED_VARIABLE")
                val keepAlive = devToKeepAlive
                try {
                    if (serverToDisconnect.connected) {
                        serverToDisconnect.disconnect()
                    }
                } catch (_: Throwable) {
                }
            }
            val coordinator = deferredCloseCoordinator
            if (gracefulShutdown && coordinator != null) {
                coordinator.scheduleDeferredClose(disconnectAction)
            } else {
                disconnectAction()
            }
        }
    }
}
