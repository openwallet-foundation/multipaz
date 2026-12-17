package org.multipaz.mdoc.transport

import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import kotlin.time.Duration

/**
 * Returns the default [BleCentralConfig] tuned for Web Bluetooth (`navigator.bluetooth`), where
 * `requestDevice()` requires transient user activation and should not be automatically restarted
 * on cancellation or failure.
 *
 * @return the default [BleCentralConfig] configured for Web Bluetooth.
 */
fun defaultWebBleCentralConfig(): BleCentralConfig = BleCentralConfig(
    scanRestartTimeout = null,
    maxScanFailureRetries = 0,
    postScanDelay = Duration.ZERO,
    maxConnectRetries = 2,
    maxDiscoverServicesRetries = 2,
)

/**
 * An [MdocTransportFactory] for Web browsers (`JS` and `WasmJS`) using the Web Bluetooth API
 * (`navigator.bluetooth`).
 *
 * Web Bluetooth only exposes GATT Central client operations, so only the following combinations
 * are supported:
 * - [MdocRole.MDOC_READER] with [MdocConnectionMethod.Ble.GattPeripheral] (reader acts as BLE Central)
 * - [MdocRole.MDOC] with [MdocConnectionMethod.Ble.GattCentral] (mdoc acts as BLE Central)
 *
 * BLE Peripheral / GATT Server modes and BLE L2CAP CoC are not supported by Web Bluetooth.
 *
 * @param maxWriteSize maximum payload bytes per GATT characteristic write chunk (must be in
 *   `20..512`, defaulting to [DEFAULT_WEB_BLE_MAX_WRITE_SIZE]).
 * @param centralConfig BLE Central timing and retry parameters.
 */
class WebMdocTransportFactory internal constructor(
    private val maxWriteSize: Int = DEFAULT_WEB_BLE_MAX_WRITE_SIZE,
    private val centralConfig: BleCentralConfig = defaultWebBleCentralConfig(),
    private val bluetoothProvider: () -> JsBluetooth?,
    private val deferredCloseCoordinator: DeferredCloseCoordinator? = webGattDeferredCloseCoordinator,
) : MdocTransportFactory {

    constructor(
        maxWriteSize: Int = DEFAULT_WEB_BLE_MAX_WRITE_SIZE,
        centralConfig: BleCentralConfig = defaultWebBleCentralConfig(),
    ) : this(
        maxWriteSize = maxWriteSize,
        centralConfig = centralConfig,
        bluetoothProvider = ::jsGetNavigatorBluetooth,
        deferredCloseCoordinator = webGattDeferredCloseCoordinator,
    )

    init {
        require(maxWriteSize in MIN_WEB_BLE_WRITE_SIZE..MAX_WEB_BLE_WRITE_SIZE) {
            "maxWriteSize must be in $MIN_WEB_BLE_WRITE_SIZE..$MAX_WEB_BLE_WRITE_SIZE, got $maxWriteSize"
        }
    }

    override fun createTransport(
        connectionMethod: MdocConnectionMethod,
        role: MdocRole,
        options: MdocTransportOptions,
    ): MdocTransport = createTransports(listOf(connectionMethod), role, options).single()

    override fun createTransports(
        connectionMethods: List<MdocConnectionMethod>,
        role: MdocRole,
        options: MdocTransportOptions,
    ): List<MdocTransport> {
        if (connectionMethods.isEmpty()) {
            return emptyList()
        }
        for (method in connectionMethods) {
            when (role) {
                MdocRole.MDOC_READER -> require(method is MdocConnectionMethod.Ble.GattPeripheral) {
                    "Web Bluetooth with role MDOC_READER only supports BLE peripheral server mode " +
                        "(GattPeripheral), got $method"
                }
                MdocRole.MDOC -> require(method is MdocConnectionMethod.Ble.GattCentral) {
                    "Web Bluetooth with role MDOC only supports BLE central client mode " +
                        "(GattCentral), got $method"
                }
            }
        }
        return createMdocTransports(
            connectionMethods = connectionMethods,
            role = role,
            options = options.copy(
                bleUseL2CAP = false,
                bleUsePeripheralAddress = false,
            ),
            centralConfig = centralConfig,
            centralHalFactory = {
                BleCentralHalWeb(
                    maxWriteSize = maxWriteSize,
                    bluetoothProvider = bluetoothProvider,
                    deferredCloseCoordinator = deferredCloseCoordinator,
                )
            },
            peripheralHalFactory = {
                throw UnsupportedOperationException("Web Bluetooth does not support BLE Peripheral mode")
            },
            nonBleTransportFactory = { method ->
                throw IllegalArgumentException("$method is not supported on Web Bluetooth")
            },
        )
    }
}

internal actual fun defaultMdocTransportFactoryCreateTransport(
    connectionMethod: MdocConnectionMethod,
    role: MdocRole,
    options: MdocTransportOptions,
): MdocTransport = WebMdocTransportFactory().createTransport(connectionMethod, role, options)

internal actual fun defaultMdocTransportFactoryCreateTransports(
    connectionMethods: List<MdocConnectionMethod>,
    role: MdocRole,
    options: MdocTransportOptions,
): List<MdocTransport> = WebMdocTransportFactory().createTransports(connectionMethods, role, options)
