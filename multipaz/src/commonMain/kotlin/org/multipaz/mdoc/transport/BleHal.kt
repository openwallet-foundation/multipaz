package org.multipaz.mdoc.transport

import kotlinx.coroutines.CancellationException
import kotlinx.io.IOException
import kotlinx.io.bytestring.ByteString
import org.multipaz.mdoc.connectionmethod.BlePeripheralAddress
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.UUID
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Abstraction for an L2CAP channel used by BLE central and peripheral mdoc transports.
 */
interface BleL2capChannel {
    /**
     * Reads up to [length] bytes into [buffer] starting at [offset].
     *
     * @param buffer the destination byte array to read into.
     * @param offset the starting index in [buffer] at which to write bytes.
     * @param length the maximum number of bytes to read.
     * @return the number of bytes read, or `-1` if the stream has reached end-of-file.
     * @throws IOException if reading from the channel fails.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IOException::class, CancellationException::class)
    suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int

    /**
     * Writes all bytes in [data] to the L2CAP channel and flushes it.
     *
     * @param data the bytes to write to the channel.
     * @throws IOException if writing to the channel fails.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IOException::class, CancellationException::class)
    suspend fun write(data: ByteString)

    /**
     * Closes the L2CAP channel.
     */
    fun close()
}

/**
 * Low-level BLE Central Hardware Abstraction Layer (HAL) used to back BLE mdoc transports.
 *
 * All ISO/IEC 18013-5 protocol state machines, continuation management, retry/backoff loops,
 * `BLEIdent` HKDF verification, GATT message chunking/reassembly, and L2CAP 4-byte length-prefixed
 * framing are handled by Multipaz's shared BLE central manager. Implementations of this interface
 * perform low-level Bluetooth central operations and forward asynchronous events to [Callback].
 */
interface BleCentralHal {
    /**
     * Asynchronous callbacks invoked by a [BleCentralHal] implementation.
     */
    interface Callback {
        /**
         * Invoked when Bluetooth central power-on check completes (or fails if [error] is non-null).
         *
         * @param error the error encountered while powering on, or `null` if successful.
         */
        fun onPowerOn(error: Throwable?)

        /** Invoked when a peripheral advertising the target service UUID has been discovered. */
        fun onPeripheralDiscovered()

        /**
         * Invoked when BLE scanning fails with [error].
         *
         * @param error the error describing why BLE scanning failed.
         */
        fun onScanFailed(error: Throwable)

        /** Invoked when a BLE connection to the discovered peripheral has been established. */
        fun onConnected()

        /** Invoked when the BLE connection to the peripheral is lost or fails to establish. */
        fun onDisconnected()

        /**
         * Invoked when GATT ATT MTU negotiation completes (or fails if [error] is non-null).
         *
         * @param mtu the negotiated GATT ATT MTU in bytes.
         * @param error the error encountered during MTU negotiation, or `null` if successful.
         */
        fun onMtuChanged(mtu: Int, error: Throwable?)

        /**
         * Invoked when GATT primary service discovery completes.
         *
         * @param hasTargetService `true` if the target mdoc GATT service was found, `false` otherwise.
         * @param error the error encountered during service discovery, or `null` if successful.
         */
        fun onServicesDiscovered(hasTargetService: Boolean, error: Throwable?)

        /**
         * Invoked when GATT characteristic discovery completes.
         *
         * @param maxWriteSize maximum GATT characteristic write payload size in bytes, or `null`
         *   if unknown.
         * @param hasL2capCharacteristic whether the optional L2CAP characteristic was discovered.
         * @param error the error encountered during characteristic discovery, or `null` if successful.
         * @param hasIdentCharacteristic whether the `Ident` characteristic was discovered.
         */
        fun onCharacteristicsDiscovered(
            maxWriteSize: Int?,
            hasL2capCharacteristic: Boolean,
            error: Throwable?,
            hasIdentCharacteristic: Boolean = true,
        )

        /**
         * Invoked when a GATT characteristic read completes.
         *
         * @param uuid the UUID of the GATT characteristic that was read.
         * @param value the read characteristic value, or `null` if the read failed.
         * @param error the error encountered during the read, or `null` if successful.
         */
        fun onCharacteristicRead(uuid: UUID, value: ByteString?, error: Throwable?)

        /**
         * Invoked when a GATT characteristic write completes.
         *
         * @param uuid the UUID of the GATT characteristic that was written.
         * @param error the error encountered during the write, or `null` if successful.
         */
        fun onCharacteristicWrite(uuid: UUID, error: Throwable?)

        /**
         * Invoked when a GATT descriptor (CCCD) write completes.
         *
         * @param characteristicUuid the UUID of the GATT characteristic whose CCCD was written.
         * @param error the error encountered during the descriptor write, or `null` if successful.
         */
        fun onDescriptorWrite(characteristicUuid: UUID, error: Throwable?)

        /**
         * Invoked when a GATT notification or indication is received for [uuid].
         *
         * @param uuid the UUID of the GATT characteristic that emitted the notification or indication.
         * @param value the received characteristic payload.
         */
        fun onCharacteristicChanged(uuid: UUID, value: ByteString)

        /**
         * Invoked when an L2CAP Connection-Oriented Channel connection attempt completes.
         *
         * @param channel the connected [BleL2capChannel], or `null` if the connection failed.
         * @param error the error encountered while connecting L2CAP, or `null` if successful.
         */
        fun onL2capConnected(channel: BleL2capChannel?, error: Throwable?)

        /**
         * Invoked when an unrecoverable asynchronous transport error occurs.
         *
         * @param error the unrecoverable asynchronous transport error.
         */
        fun onError(error: Throwable)
    }

    /**
     * Whether a connection to the peripheral has already been established.
     */
    val isConnected: Boolean

    /**
     * Whether [connectL2cap] requires an active BLE peripheral connection ([connectToPeripheral])
     * to be established first even when [BleCentralConfig.requireL2capPeripheralConnectedFirst] is
     * `false` (for example on Android when [setPeripheralAddress] is used without scanning, because
     * `BluetoothSocket.connect()` does not forward `BluetoothDevice` random address type unless an
     * LE ACL link or scan-cache entry already exists).
     */
    val requiresPeripheralConnectionBeforeL2cap: Boolean
        get() = false

    /**
     * Registers the [Callback] receiver for asynchronous BLE central events.
     *
     * @param callback the [Callback] to receive BLE central events.
     */
    fun setCallback(callback: Callback)

    /** Checks or waits for the BLE central radio/stack to power on, reporting via [Callback.onPowerOn]. */
    fun waitForPowerOn()

    /**
     * Configures the peer peripheral's BLE device address (`BD_ADDR` + address type) learned during
     * engagement, if supported by the underlying Bluetooth stack.
     *
     * When this returns `true`, the HAL has bound to [peripheralAddress] directly and the central
     * manager skips BLE UUID scanning ([startScan]) and proceeds directly to [connectToPeripheral] or
     * [connectL2cap]. When this returns `false` (the default, e.g. on platforms that do not support
     * connecting by raw LE address), the central manager falls back to scanning for the service UUID.
     *
     * @param peripheralAddress the peripheral's 6-byte address and address type.
     * @return `true` if direct address-based connection is supported and configured, `false` otherwise.
     */
    fun setPeripheralAddress(peripheralAddress: BlePeripheralAddress): Boolean = false

    /**
     * Starts scanning for peripherals advertising [serviceUuid].
     *
     * @param serviceUuid the target GATT service UUID to scan for.
     */
    fun startScan(serviceUuid: UUID)

    /** Stops an active BLE scan. */
    fun stopScan()

    /** Notifies the HAL that scanning has been stopped after discovering the target peripheral. */
    fun onScanStoppedAfterDiscovery()

    /** Initiates a BLE connection to the discovered peripheral. */
    fun connectToPeripheral()

    /**
     * Requests a GATT ATT MTU of [mtu] bytes.
     *
     * @param mtu the desired GATT ATT MTU in bytes.
     */
    fun requestMtu(mtu: Int)

    /**
     * Discovers GATT services on the connected peripheral, checking for [serviceUuid].
     *
     * @param serviceUuid the target GATT service UUID to discover.
     */
    fun discoverServices(serviceUuid: UUID)

    /**
     * Discovers the ISO/IEC 18013-5 GATT characteristics on the connected peripheral.
     *
     * @param stateCharacteristicUuid UUID of the `State` GATT characteristic.
     * @param client2ServerCharacteristicUuid UUID of the `Client2Server` GATT characteristic.
     * @param server2ClientCharacteristicUuid UUID of the `Server2Client` GATT characteristic.
     * @param identCharacteristicUuid UUID of the `Ident` GATT characteristic, or `null` if unused.
     * @param l2capCharacteristicUuid UUID of the optional `L2CAP` GATT characteristic, or `null`
     *   if unused.
     */
    fun discoverCharacteristics(
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?
    )

    /**
     * Reads the GATT characteristic with [uuid].
     *
     * @param uuid the UUID of the GATT characteristic to read.
     */
    fun readCharacteristic(uuid: UUID)

    /**
     * Enables GATT notifications on [characteristicUuid] by writing its CCCD.
     *
     * @param characteristicUuid the UUID of the GATT characteristic to enable notifications on.
     */
    fun enableNotifications(characteristicUuid: UUID)

    /**
     * Writes [value] to the GATT characteristic with [uuid] (using Write Without Response or
     * Write With Response according to the characteristic's properties) and invokes
     * [Callback.onCharacteristicWrite] when completed.
     *
     * @param uuid the UUID of the GATT characteristic to write to.
     * @param value the payload bytes to write.
     */
    fun writeCharacteristic(uuid: UUID, value: ByteString)

    /**
     * Initiates an L2CAP Connection-Oriented Channel to [psm] on the peripheral.
     *
     * @param psm the L2CAP Protocol/Service Multiplexer (PSM) to connect to.
     */
    fun connectL2cap(psm: Int)

    /** Cleans up any partially established L2CAP channel attempt before retrying. */
    fun closeConnectedL2capAttempt()

    /** Gracefully shuts down active BLE central connections/controllers before [close]. */
    suspend fun shutdown() {}

    /**
     * Immediately initiates closure of the HAL and releases underlying resources.
     *
     * Implementations also own closing any active [BleL2capChannel] delivered via
     * [Callback.onL2capConnected], either immediately or on a short deferred timer so buffered
     * outbound frames can finish transmitting over the radio.
     */
    fun close()
}

/**
 * Low-level BLE Peripheral Hardware Abstraction Layer (HAL) used to back BLE mdoc transports.
 *
 * All ISO/IEC 18013-5 protocol state machines, continuation management, `BLEIdent` HKDF calculation,
 * L2CAP PSM 4-byte big-endian encoding, GATT message chunking/reassembly, and L2CAP 4-byte
 * length-prefixed framing are handled by Multipaz's shared BLE peripheral manager. Implementations
 * of this interface perform low-level Bluetooth peripheral operations and forward asynchronous
 * events to [Callback].
 */
interface BlePeripheralHal {
    /**
     * Asynchronous callbacks invoked by a [BlePeripheralHal] implementation.
     */
    interface Callback {
        /**
         * Invoked when Bluetooth peripheral power-on check completes (or fails if [error] is non-null).
         *
         * @param error the error encountered while powering on, or `null` if successful.
         */
        fun onPowerOn(error: Throwable?)

        /**
         * Invoked when an L2CAP server channel has been published with [psm] (or failed if [error] is non-null).
         *
         * @param psm the published L2CAP PSM, or `null` if publishing failed.
         * @param error the error encountered while publishing L2CAP, or `null` if successful.
         */
        fun onL2capPublished(psm: Int?, error: Throwable?)

        /**
         * Invoked when the GATT server service has been registered.
         *
         * @param error the error encountered while adding the GATT service, or `null` if successful.
         */
        fun onServiceAdded(error: Throwable?)

        /**
         * Invoked when BLE advertising has started.
         *
         * @param error the error encountered while starting advertising, or `null` if successful.
         */
        fun onAdvertisingStarted(error: Throwable?)

        /**
         * Invoked when the connected central negotiates a GATT ATT [mtu].
         *
         * @param mtu the negotiated GATT ATT MTU in bytes.
         */
        fun onMtuChanged(mtu: Int)

        /**
         * Invoked when a connected central requests to read characteristic [uuid].
         *
         * @param requestId the identifier of the read request, to pass to [sendReadResponse].
         * @param uuid the UUID of the GATT characteristic requested to be read.
         */
        fun onCharacteristicReadRequest(requestId: Int, uuid: UUID)

        /**
         * Invoked when a connected central writes [value] to characteristic [uuid].
         *
         * @param uuid the UUID of the GATT characteristic being written.
         * @param value the bytes written by the central.
         * @param maxWriteSizeForCentral maximum GATT write payload size for the connected central,
         *   or `null` if unknown.
         */
        fun onCharacteristicWriteRequest(
            uuid: UUID,
            value: ByteString,
            maxWriteSizeForCentral: Int?
        )

        /**
         * Invoked when a GATT notification for [uuid] has been sent (or failed if [error] is non-null).
         *
         * @param uuid the UUID of the GATT characteristic for which the notification was sent.
         * @param error the error encountered while sending the notification, or `null` if successful.
         */
        fun onNotificationSent(uuid: UUID, error: Throwable?)

        /**
         * Invoked when a central connects to the published L2CAP [channel].
         *
         * @param channel the connected client [BleL2capChannel].
         */
        fun onL2capClientConnected(channel: BleL2capChannel)

        /** Invoked when the connected central disconnects. */
        fun onCentralDisconnected()

        /**
         * Invoked when an unrecoverable asynchronous transport error occurs.
         *
         * @param error the unrecoverable asynchronous transport error.
         */
        fun onError(error: Throwable)
    }

    /**
     * The BLE peripheral device address (`BD_ADDR` + address type) advertised by this peripheral,
     * or `null` if not yet initialized or if the underlying Bluetooth stack does not expose it.
     */
    val peripheralAddress: BlePeripheralAddress?
        get() = null

    /**
     * Registers the [Callback] receiver for asynchronous BLE peripheral events.
     *
     * @param callback the [Callback] to receive BLE peripheral events.
     */
    fun setCallback(callback: Callback)

    /** Checks or waits for the BLE peripheral radio/stack to power on, reporting via [Callback.onPowerOn]. */
    fun waitForPowerOn()

    /** Publishes an insecure L2CAP server channel, reporting its PSM via [Callback.onL2capPublished]. */
    fun publishL2capChannel()

    /**
     * Closes any published L2CAP server listener so no new L2CAP client connections are accepted
     * (already-accepted client channels remain open).
     */
    fun closeL2capServer()

    /**
     * Sets up the GATT server and registers the ISO/IEC 18013-5 service and characteristics.
     *
     * @param serviceUuid the mdoc GATT service UUID to expose.
     * @param stateCharacteristicUuid UUID of the `State` GATT characteristic.
     * @param client2ServerCharacteristicUuid UUID of the `Client2Server` GATT characteristic.
     * @param server2ClientCharacteristicUuid UUID of the `Server2Client` GATT characteristic.
     * @param identCharacteristicUuid UUID of the `Ident` GATT characteristic, or `null` if unused.
     * @param l2capCharacteristicUuid UUID of the optional `L2CAP` GATT characteristic, or `null`
     *   if unused.
     * @param encodedL2capPsm 4-byte big-endian encoded L2CAP PSM for the L2CAP characteristic, or
     *   `null` if unused.
     */
    fun setupGattServerAndAddService(
        serviceUuid: UUID,
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?,
        encodedL2capPsm: ByteString?
    )

    /**
     * Starts BLE advertising for [serviceUuid].
     *
     * @param serviceUuid the GATT service UUID to advertise.
     */
    fun startAdvertising(serviceUuid: UUID)

    /** Stops BLE advertising. */
    fun stopAdvertising()

    /**
     * Sends a GATT read response for [requestId].
     *
     * @param requestId the identifier of the read request from [Callback.onCharacteristicReadRequest].
     * @param statusSuccess `true` to indicate success, `false` to indicate an error response.
     * @param value the characteristic value bytes to send in the response.
     */
    fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteString)

    /**
     * Sends a GATT notification with [value] for characteristic [uuid].
     *
     * @param uuid the UUID of the GATT characteristic to notify.
     * @param value the notification payload bytes to send.
     */
    fun notifyCharacteristicChanged(uuid: UUID, value: ByteString)

    /** Gracefully shuts down active BLE peripheral connections/controllers before [close]. */
    suspend fun shutdown() {}

    /**
     * Immediately initiates closure of the HAL and releases underlying resources.
     *
     * Implementations also own closing any active [BleL2capChannel] delivered via
     * [Callback.onL2capClientConnected], either immediately or on a short deferred timer so
     * buffered outbound frames can finish transmitting over the radio.
     */
    fun close()
}

/**
 * Timing, retry, and connection parameters for BLE Central operations when constructing a BLE
 * [MdocTransport] via [createBleMdocTransport].
 *
 * @property scanRestartTimeout if non-null, periodically stops and restarts BLE scanning after this
 *   duration while waiting for a peripheral, working around OS or controller scan stalls.
 * @property maxScanFailureRetries maximum number of additional scan attempts after [BleCentralHal.Callback.onScanFailed].
 * @property scanFailureRetryDelay delay before restarting a BLE scan after [BleCentralHal.Callback.onScanFailed].
 * @property postScanDelay delay inserted after stopping a BLE scan before initiating a connection.
 * @property maxConnectRetries maximum number of additional BLE connection attempts after an initial failure.
 * @property connectRetryDelay delay between BLE connection retry attempts.
 * @property maxDiscoverServicesRetries maximum number of additional GATT discovery/read/CCCD-write attempts.
 * @property discoverServicesRetryDelay delay between GATT retry attempts.
 * @property requireL2capPeripheralConnectedFirst if `true`, establishes a peripheral-level BLE connection
 *   before calling [BleCentralHal.connectL2cap] when the L2CAP PSM is provided in engagement.
 * @property l2capConnectTimeout per-attempt timeout for opening an L2CAP channel, or `null` for no timeout.
 * @property maxL2capConnectRetries maximum number of attempts to open the L2CAP channel before failing.
 * @property l2capRetryInitialDelay initial backoff delay before the second L2CAP connection attempt.
 * @property l2capRetryMaxDelay maximum backoff delay between L2CAP connection retry attempts.
 */
data class BleCentralConfig(
    val scanRestartTimeout: Duration? = 10.seconds,
    val maxScanFailureRetries: Int = 10,
    val scanFailureRetryDelay: Duration = 500.milliseconds,
    val postScanDelay: Duration = 150.milliseconds,
    val maxConnectRetries: Int = 10,
    val connectRetryDelay: Duration = 500.milliseconds,
    val maxDiscoverServicesRetries: Int = 10,
    val discoverServicesRetryDelay: Duration = 500.milliseconds,
    val requireL2capPeripheralConnectedFirst: Boolean = false,
    val l2capConnectTimeout: Duration? = 3.seconds,
    val maxL2capConnectRetries: Int = 10,
    val l2capRetryInitialDelay: Duration = 500.milliseconds,
    val l2capRetryMaxDelay: Duration = 4.seconds,
)

/**
 * Creates a BLE [MdocTransport] for a single-mode [connectionMethod] and [role] backed by the given
 * [centralHalFactory] and [peripheralHalFactory].
 *
 * @param connectionMethod the single-mode BLE connection method.
 * @param role the mdoc role ([MdocRole.MDOC] or [MdocRole.MDOC_READER]).
 * @param options options for the [MdocTransport].
 * @param centralConfig retry, scan-restart, and L2CAP parameters used when this endpoint acts as BLE Central.
 * @param centralHalFactory factory invoked to create a [BleCentralHal] when this endpoint acts as BLE Central.
 * @param peripheralHalFactory factory invoked to create a [BlePeripheralHal] when this endpoint acts as BLE Peripheral.
 * @return an [MdocTransport] ready to advertise or open.
 * @throws IllegalArgumentException if [connectionMethod] is missing required `uuid` or `psm` parameters.
 */
@Throws(IllegalArgumentException::class)
fun createBleMdocTransport(
    connectionMethod: MdocConnectionMethod.Ble,
    role: MdocRole,
    options: MdocTransportOptions = MdocTransportOptions(),
    centralConfig: BleCentralConfig = BleCentralConfig(),
    centralHalFactory: () -> BleCentralHal,
    peripheralHalFactory: () -> BlePeripheralHal,
): MdocTransport = createMdocTransports(
    connectionMethods = listOf(connectionMethod),
    role = role,
    options = options,
    centralConfig = centralConfig,
    centralHalFactory = centralHalFactory,
    peripheralHalFactory = peripheralHalFactory,
    nonBleTransportFactory = { throw IllegalArgumentException("Expected BLE method, got $it") },
).single()

/**
 * Creates the [MdocTransport] instances needed to serve [connectionMethods] for [role], coalescing
 * co-hosted BLE Peripheral modes (direct-L2CAP + GATT sharing the same non-null service UUID) onto
 * a single dual-mode BLE Peripheral [MdocTransport] and delegating non-BLE methods to
 * [nonBleTransportFactory].
 *
 * If [connectionMethods] is empty, this returns `emptyList()`.
 *
 * @param connectionMethods the connection methods to create transports for.
 * @param role the mdoc role ([MdocRole.MDOC] or [MdocRole.MDOC_READER]).
 * @param options options for the [MdocTransport] instances.
 * @param centralConfig retry, scan-restart, and L2CAP parameters used when acting as BLE Central.
 * @param centralHalFactory factory invoked to create a [BleCentralHal] when acting as BLE Central.
 * @param peripheralHalFactory factory invoked to create a [BlePeripheralHal] when acting as BLE Peripheral.
 * @param nonBleTransportFactory factory invoked to create a transport for each non-BLE [MdocConnectionMethod].
 * @return the created [MdocTransport] instances, or `emptyList()` if [connectionMethods] is empty.
 * @throws IllegalArgumentException if any entry in [connectionMethods] is missing required `uuid`/`psm`
 *   parameters or is unsupported by [nonBleTransportFactory].
 */
@Throws(IllegalArgumentException::class)
fun createMdocTransports(
    connectionMethods: List<MdocConnectionMethod>,
    role: MdocRole,
    options: MdocTransportOptions = MdocTransportOptions(),
    centralConfig: BleCentralConfig = BleCentralConfig(),
    centralHalFactory: () -> BleCentralHal,
    peripheralHalFactory: () -> BlePeripheralHal,
    nonBleTransportFactory: (MdocConnectionMethod) -> MdocTransport,
): List<MdocTransport> = createMdocTransportsFromManagers(
    connectionMethods = connectionMethods,
    role = role,
    options = options,
    centralManagerFactory = {
        BleCentralManagerImpl(
            hal = centralHalFactory(),
            scanRestartTimeout = centralConfig.scanRestartTimeout,
            maxScanFailureRetries = centralConfig.maxScanFailureRetries,
            scanFailureRetryDelay = centralConfig.scanFailureRetryDelay,
            postScanDelay = centralConfig.postScanDelay,
            maxConnectRetries = centralConfig.maxConnectRetries,
            connectRetryDelay = centralConfig.connectRetryDelay,
            maxDiscoverServicesRetries = centralConfig.maxDiscoverServicesRetries,
            discoverServicesRetryDelay = centralConfig.discoverServicesRetryDelay,
            requireL2capPeripheralConnectedFirst = centralConfig.requireL2capPeripheralConnectedFirst,
            l2capConnectTimeout = centralConfig.l2capConnectTimeout,
            maxL2capConnectRetries = centralConfig.maxL2capConnectRetries,
            l2capRetryInitialDelay = centralConfig.l2capRetryInitialDelay,
            l2capRetryMaxDelay = centralConfig.l2capRetryMaxDelay,
        )
    },
    peripheralManagerFactory = {
        BlePeripheralManagerImpl(hal = peripheralHalFactory())
    },
    nonBleTransportFactory = nonBleTransportFactory,
)

private sealed interface CoalescedTransportSpec {
    data class SingleBle(val method: MdocConnectionMethod.Ble, val uuid: UUID) : CoalescedTransportSpec
    data class DualBlePeripheral(
        val uuid: UUID,
        val peripheralAddress: BlePeripheralAddress?,
    ) : CoalescedTransportSpec
    data class ReadyNonBle(val transport: MdocTransport) : CoalescedTransportSpec
}

internal fun createMdocTransportsFromManagers(
    connectionMethods: List<MdocConnectionMethod>,
    role: MdocRole,
    options: MdocTransportOptions,
    centralManagerFactory: () -> BleCentralManager,
    peripheralManagerFactory: () -> BlePeripheralManager,
    nonBleTransportFactory: (MdocConnectionMethod) -> MdocTransport,
): List<MdocTransport> {
    if (connectionMethods.isEmpty()) {
        return emptyList()
    }

    // Validate all entries and instantiate lightweight non-BLE transports before allocating any
    // BLE managers or background coroutine scopes so partial validation failures leak nothing.
    val specs = mutableListOf<CoalescedTransportSpec>()
    val consumedIndices = mutableSetOf<Int>()
    for ((index, connectionMethod) in connectionMethods.withIndex()) {
        if (index in consumedIndices) continue
        if (connectionMethod !is MdocConnectionMethod.Ble) {
            specs.add(CoalescedTransportSpec.ReadyNonBle(nonBleTransportFactory(connectionMethod)))
            continue
        }

        val uuid = requireNotNull(connectionMethod.uuid) {
            "uuid is required for BLE transport ($connectionMethod)"
        }
        val partnerIndex = findCoHostedBlePeripheralPartnerIndex(
            methods = connectionMethods,
            index = index,
            ble = connectionMethod,
            uuid = uuid,
            role = role,
            consumedIndices = consumedIndices,
        )
        if (partnerIndex != null) {
            val partner = connectionMethods[partnerIndex] as MdocConnectionMethod.Ble
            require(
                connectionMethod.peripheralAddress == null ||
                    partner.peripheralAddress == null ||
                    connectionMethod.peripheralAddress == partner.peripheralAddress
            ) {
                "Conflicting peripheralAddress values in co-hosted BLE peripheral connection methods"
            }
            consumedIndices.add(partnerIndex)
            specs.add(
                CoalescedTransportSpec.DualBlePeripheral(
                    uuid = uuid,
                    peripheralAddress = connectionMethod.peripheralAddress ?: partner.peripheralAddress,
                )
            )
        } else {
            if (connectionMethod is MdocConnectionMethod.Ble.DirectL2capCentral && role == MdocRole.MDOC) {
                requireNotNull(connectionMethod.psm) {
                    "psm is required for DirectL2capCentral when role is MDOC"
                }
            } else if (
                connectionMethod is MdocConnectionMethod.Ble.DirectL2capPeripheral &&
                role == MdocRole.MDOC_READER
            ) {
                requireNotNull(connectionMethod.psm) {
                    "psm is required for DirectL2capPeripheral when role is MDOC_READER"
                }
            }
            specs.add(CoalescedTransportSpec.SingleBle(method = connectionMethod, uuid = uuid))
        }
    }

    return specs.map { spec ->
        when (spec) {
            is CoalescedTransportSpec.ReadyNonBle -> spec.transport
            is CoalescedTransportSpec.DualBlePeripheral -> when (role) {
                MdocRole.MDOC -> BleTransportPeripheralMdoc(
                    role = role,
                    options = options,
                    peripheralManager = peripheralManagerFactory(),
                    uuid = spec.uuid,
                    gattEnabled = true,
                    directL2capEnabled = true,
                    configuredPeripheralAddress = spec.peripheralAddress,
                )
                MdocRole.MDOC_READER -> BleTransportCentralMdocReader(
                    role = role,
                    options = options,
                    peripheralManager = peripheralManagerFactory(),
                    uuid = spec.uuid,
                    gattEnabled = true,
                    directL2capEnabled = true,
                    configuredPeripheralAddress = spec.peripheralAddress,
                )
            }
            is CoalescedTransportSpec.SingleBle -> createSingleBleTransportFromManagers(
                connectionMethod = spec.method,
                uuid = spec.uuid,
                role = role,
                options = options,
                centralManagerFactory = centralManagerFactory,
                peripheralManagerFactory = peripheralManagerFactory,
            )
        }
    }
}

private fun findCoHostedBlePeripheralPartnerIndex(
    methods: List<MdocConnectionMethod>,
    index: Int,
    ble: MdocConnectionMethod.Ble,
    uuid: UUID,
    role: MdocRole,
    consumedIndices: Set<Int>,
): Int? {
    val localIsBlePeripheral = when (role) {
        MdocRole.MDOC -> ble.isMdocPeripheral
        MdocRole.MDOC_READER -> ble.isMdocCentral
    }
    if (!localIsBlePeripheral) return null
    for (candidateIndex in (index + 1) until methods.size) {
        if (candidateIndex in consumedIndices) continue
        val candidate = methods[candidateIndex] as? MdocConnectionMethod.Ble ?: continue
        val candidateIsSamePeripheralRole = when (role) {
            MdocRole.MDOC -> candidate.isMdocPeripheral
            MdocRole.MDOC_READER -> candidate.isMdocCentral
        }
        if (candidateIsSamePeripheralRole &&
            candidate.uuid == uuid &&
            candidate.isDirectL2cap != ble.isDirectL2cap
        ) {
            return candidateIndex
        }
    }
    return null
}

private fun createSingleBleTransportFromManagers(
    connectionMethod: MdocConnectionMethod.Ble,
    uuid: UUID,
    role: MdocRole,
    options: MdocTransportOptions,
    centralManagerFactory: () -> BleCentralManager,
    peripheralManagerFactory: () -> BlePeripheralManager,
): MdocTransport = when (connectionMethod) {
    is MdocConnectionMethod.Ble.GattCentral -> when (role) {
        MdocRole.MDOC -> BleTransportCentralMdoc(
            role = role,
            options = options,
            centralManager = centralManagerFactory(),
            uuid = uuid,
            psm = null,
            peripheralAddress = connectionMethod.peripheralAddress,
        )
        MdocRole.MDOC_READER -> BleTransportCentralMdocReader(
            role = role,
            options = options,
            peripheralManager = peripheralManagerFactory(),
            uuid = uuid,
            gattEnabled = true,
            directL2capEnabled = false,
            configuredPeripheralAddress = connectionMethod.peripheralAddress,
        )
    }
    is MdocConnectionMethod.Ble.DirectL2capCentral -> when (role) {
        MdocRole.MDOC -> BleTransportCentralMdoc(
            role = role,
            options = options,
            centralManager = centralManagerFactory(),
            uuid = uuid,
            psm = connectionMethod.psm!!,
            peripheralAddress = connectionMethod.peripheralAddress,
        )
        MdocRole.MDOC_READER -> BleTransportCentralMdocReader(
            role = role,
            options = options,
            peripheralManager = peripheralManagerFactory(),
            uuid = uuid,
            gattEnabled = false,
            directL2capEnabled = true,
            configuredPeripheralAddress = connectionMethod.peripheralAddress,
        )
    }
    is MdocConnectionMethod.Ble.GattPeripheral -> when (role) {
        MdocRole.MDOC -> BleTransportPeripheralMdoc(
            role = role,
            options = options,
            peripheralManager = peripheralManagerFactory(),
            uuid = uuid,
            gattEnabled = true,
            directL2capEnabled = false,
            configuredPeripheralAddress = connectionMethod.peripheralAddress,
        )
        MdocRole.MDOC_READER -> BleTransportPeripheralMdocReader(
            role = role,
            options = options,
            centralManager = centralManagerFactory(),
            uuid = uuid,
            psm = null,
            peripheralAddress = connectionMethod.peripheralAddress,
        )
    }
    is MdocConnectionMethod.Ble.DirectL2capPeripheral -> when (role) {
        MdocRole.MDOC -> BleTransportPeripheralMdoc(
            role = role,
            options = options,
            peripheralManager = peripheralManagerFactory(),
            uuid = uuid,
            gattEnabled = false,
            directL2capEnabled = true,
            configuredPeripheralAddress = connectionMethod.peripheralAddress,
        )
        MdocRole.MDOC_READER -> BleTransportPeripheralMdocReader(
            role = role,
            options = options,
            centralManager = centralManagerFactory(),
            uuid = uuid,
            psm = connectionMethod.psm!!,
            peripheralAddress = connectionMethod.peripheralAddress,
        )
    }
}
