package org.multipaz.mdoc.transport

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.appendUInt32
import kotlin.math.min
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.uuid.Uuid

/**
 * Unit and integration tests for [BleCentralManagerImpl] and [BlePeripheralManagerImpl].
 *
 * Whereas [BleTransportTest] tests each transport class in isolation with a single-sided fake HAL,
 * this test suite focuses on the protocol logic inside [BleCentralManagerImpl] and
 * [BlePeripheralManagerImpl]:
 * - **Two-sided end-to-end communication**: Using [PairedBleHalBridge] to connect a real
 *   [BleCentralManagerImpl] and a real [BlePeripheralManagerImpl] directly to each other in memory,
 *   verifying multi-chunk GATT splitting (`0x01` / `0x00` headers) and reassembly, `BLEIdent`
 *   HKDF-SHA-256 derivation and verification, L2CAP PSM discovery via GATT characteristic, and
 *   direct L2CAP connections via engagement.
 * - **Partial L2CAP stream reads**: Using [InMemoryBleL2capChannel] to split incoming byte streams
 *   into small slices (17 bytes at a time) so [readNOctets] and [readFromL2capChannel] must loop to
 *   reassemble 4-byte length prefixes and multi-kilobyte payloads.
 * - **Retry and backoff state machine**: Verifying scan timeout restarts, GATT connection retries,
 *   service discovery retries, and L2CAP exponential backoff retries in [BleCentralManagerImpl].
 * - **Protocol error conditions**: Verifying rejection of mismatched `BLEIdent` values, invalid
 *   negotiated MTU values (`< 22`), malformed GATT chunk headers, and `Ident` reads before
 *   [BlePeripheralManager.setESenderKeyBytes] is called.
 * - **Deferred L2CAP close**: Verifying [DeferredCloseCoordinator], delegation of L2CAP channel
 *   teardown from BLE managers to HALs, and deferred L2CAP close preserving in-flight termination
 *   messages across both central and peripheral roles.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class BleManagerImplTest {
    private lateinit var eDeviceKey: ByteString
    private lateinit var eReaderKey: ByteString
    private val serviceUuid = Uuid.parseHexDash("11111111-2222-3333-4444-555555555555")

    @BeforeTest
    fun setup() = runTest {
        eDeviceKey = buildDeviceEngagement(
            eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).use { it.publicKey }
        ) {}.eDeviceKeyBytes
        eReaderKey = buildDeviceEngagement(
            eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).use { it.publicKey }
        ) {}.eDeviceKeyBytes
    }

    /**
     * End-to-end test of [BleTransportCentralMdoc] + [BleTransportCentralMdocReader] using the real
     * [BleCentralManagerImpl] and [BlePeripheralManagerImpl] wired together over GATT with chunked
     * messages and `BLEIdent` HKDF verification.
     */
    @Test
    fun endToEndCentralClientModeOverGattWithChunkingAndIdent() = runTest {
        val bridge = PairedBleHalBridge(negotiatedMtu = 103) // maxCharacteristicSize = 100, chunk payload = 99
        val centralManager = BleCentralManagerImpl(
            hal = bridge.centralHal,
            postScanDelay = Duration.ZERO
        )
        val peripheralManager = BlePeripheralManagerImpl(
            hal = bridge.peripheralHal
        )

        val mdoc = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(bleUseL2CAP = false),
            centralManager = centralManager,
            uuid = serviceUuid,
            psm = null
        )
        val reader = BleTransportCentralMdocReader(
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(bleUseL2CAP = false),
            peripheralManager = peripheralManager,
            uuid = serviceUuid
        )

        reader.advertise()
        assertEquals(MdocTransport.State.ADVERTISING, reader.state.value)

        // Open both sides concurrently; central will scan, connect, negotiate MTU 103, discover service/chars,
        // verify reader BLEIdent (using eReaderKey), subscribe, and write 0x01 to state characteristic.
        val readerOpenJob = async(start = CoroutineStart.UNDISPATCHED) { reader.open(eReaderKey) }
        val mdocOpenJob = async { mdoc.open(eReaderKey) }
        readerOpenJob.await()
        mdocOpenJob.await()

        assertEquals(MdocTransport.State.CONNECTED, mdoc.state.value)
        assertEquals(MdocTransport.State.CONNECTED, reader.state.value)
        assertEquals(100, centralManager.maxCharacteristicSize)
        assertEquals(100, peripheralManager.maxCharacteristicSize)

        // Send a 350-byte message from mdoc (Central) -> reader (Peripheral), requiring 4 GATT chunks (99+99+99+53)
        val msgFromMdoc = ByteString(ByteArray(350) { (it * 3).toByte() })
        mdoc.sendMessage(msgFromMdoc)
        assertEquals(msgFromMdoc, reader.waitForMessage())
        assertEquals(4, bridge.centralToPeripheralCharacteristicWrites.size)
        assertEquals(0x01, bridge.centralToPeripheralCharacteristicWrites[0][0].toInt())
        assertEquals(0x01, bridge.centralToPeripheralCharacteristicWrites[1][0].toInt())
        assertEquals(0x01, bridge.centralToPeripheralCharacteristicWrites[2][0].toInt())
        assertEquals(0x00, bridge.centralToPeripheralCharacteristicWrites[3][0].toInt())

        // Send a 250-byte message from reader (Peripheral) -> mdoc (Central), requiring 3 GATT notifications (99+99+52)
        val msgFromReader = ByteString(ByteArray(250) { (it * 7).toByte() })
        reader.sendMessage(msgFromReader)
        assertEquals(msgFromReader, mdoc.waitForMessage())
        assertEquals(3, bridge.peripheralToCentralNotifications.size)
        assertEquals(0x01, bridge.peripheralToCentralNotifications[0][0].toInt())
        assertEquals(0x01, bridge.peripheralToCentralNotifications[1][0].toInt())
        assertEquals(0x00, bridge.peripheralToCentralNotifications[2][0].toInt())

        // Transport-specific termination from reader -> mdoc via state characteristic (0x02)
        reader.sendMessage(ByteString())
        assertEquals(ByteString(), mdoc.waitForMessage())

        // Transport-specific termination from mdoc -> reader via state characteristic (0x02)
        mdoc.sendMessage(ByteString())
        assertEquals(ByteString(), reader.waitForMessage())

        mdoc.close()
        reader.close()
    }

    /**
     * End-to-end test of [BleTransportPeripheralMdoc] + [BleTransportPeripheralMdocReader] using the real
     * [BlePeripheralManagerImpl] and [BleCentralManagerImpl] wired together over L2CAP discovered via GATT
     * characteristic.
     */
    @Test
    fun endToEndPeripheralServerModeOverL2capViaCharacteristic() = runTest {
        withContext(Dispatchers.Default) {
            val bridge = PairedBleHalBridge(publishedL2capPsm = 192)
            val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
            val centralManager = BleCentralManagerImpl(
                hal = bridge.centralHal,
                postScanDelay = Duration.ZERO
            )

            val mdoc = BleTransportPeripheralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(bleUseL2CAP = true),
                peripheralManager = peripheralManager,
                uuid = serviceUuid
            )
            val reader = BleTransportPeripheralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(bleUseL2CAP = true),
                centralManager = centralManager,
                uuid = serviceUuid,
                psm = null
            )

            mdoc.advertise()
            assertEquals(192, peripheralManager.l2capPsm)

            val mdocOpenJob = async(start = CoroutineStart.UNDISPATCHED) { mdoc.open(eDeviceKey) }
            val readerOpenJob = async { reader.open(eDeviceKey) }
            mdocOpenJob.await()
            readerOpenJob.await()

            assertTrue(centralManager.usingL2cap)
            assertTrue(peripheralManager.usingL2cap)
            assertEquals(192, centralManager.l2capPsm)

            val request = ByteString(ByteArray(2048) { (it and 0xff).toByte() })
            reader.sendMessage(request)
            assertEquals(request, withTimeout(5.seconds) { mdoc.waitForMessage() })

            val response = ByteString(ByteArray(4096) { ((it * 5) and 0xff).toByte() })
            mdoc.sendMessage(response)
            assertEquals(response, withTimeout(5.seconds) { reader.waitForMessage() })

            mdoc.close()
            reader.close()
        }
    }

    /**
     * End-to-end test of direct L2CAP connection when PSM is provided in engagement (`directL2capEnabled = true`),
     * including the iOS path where `requireL2capPeripheralConnectedFirst = true`.
     */
    @Test
    fun endToEndDirectL2capInEngagementConnectsPeripheralFirstWhenConfigured() = runTest {
        withContext(Dispatchers.Default) {
            val bridge = PairedBleHalBridge(publishedL2capPsm = 144)
            val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
            val centralManager = BleCentralManagerImpl(
                hal = bridge.centralHal,
                postScanDelay = Duration.ZERO,
                requireL2capPeripheralConnectedFirst = true
            )

            val mdoc = BleTransportPeripheralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(),
                peripheralManager = peripheralManager,
                uuid = serviceUuid,
                gattEnabled = false,
                directL2capEnabled = true,
            )
            mdoc.advertise()
            val psm = peripheralManager.l2capPsm
            assertEquals(144, psm)

            val reader = BleTransportPeripheralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(),
                centralManager = centralManager,
                uuid = serviceUuid,
                psm = psm
            )

            val mdocOpenJob = async(start = CoroutineStart.UNDISPATCHED) { mdoc.open(eDeviceKey) }
            val readerOpenJob = async { reader.open(eDeviceKey) }
            mdocOpenJob.await()
            readerOpenJob.await()

            assertTrue(bridge.centralHal.isConnected)
            assertTrue(centralManager.usingL2cap)
            assertTrue(peripheralManager.usingL2cap)

            val msg = ByteString(42, 43, 44)
            reader.sendMessage(msg)
            assertEquals(msg, withTimeout(5.seconds) { mdoc.waitForMessage() })

            mdoc.close()
            reader.close()
        }
    }

    /**
     * Verifies that `checkReaderIdentMatches` rejects a mismatched `BLEIdent` characteristic value.
     */
    @Test
    fun centralManagerRejectsMismatchedBleIdent() = runTest {
        val bridge = PairedBleHalBridge()
        val centralManager = BleCentralManagerImpl(
            hal = bridge.centralHal,
            postScanDelay = Duration.ZERO
        )
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)

        val mdoc = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            centralManager = centralManager,
            uuid = serviceUuid,
            psm = null
        )
        val reader = BleTransportCentralMdocReader(
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(),
            peripheralManager = peripheralManager,
            uuid = serviceUuid
        )

        reader.advertise()
        // Reader sets eDeviceKey instead of eReaderKey, causing a BLEIdent mismatch!
        val readerOpenJob = async { reader.open(eDeviceKey) }
        testScheduler.runCurrent()
        val error = assertFailsWith<MdocTransportException> {
            mdoc.open(eReaderKey)
        }
        assertTrue(error.cause?.message?.contains("for ident, got") == true)
        assertEquals(MdocTransport.State.FAILED, mdoc.state.value)
        readerOpenJob.cancel()
        reader.close()
    }

    /**
     * Verifies that when a GATT-server reader omits the `Ident` characteristic (for example, a
     * third-party Reader QR peripheral), [BleCentralManagerImpl] logs a warning, records
     * [TransportWarningCode.BLE_IDENT_NOT_SET], and completes the connection cleanly.
     */
    @Test
    fun centralManagerContinuesWithWarningWhenPeripheralOmitsIdentCharacteristic() = runTest {
        val bridge = PairedBleHalBridge(omitIdentCharacteristic = true)
        val centralManager = BleCentralManagerImpl(
            hal = bridge.centralHal,
            postScanDelay = Duration.ZERO,
        )
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)

        val mdoc = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            centralManager = centralManager,
            uuid = serviceUuid,
            psm = null,
        )
        val reader = BleTransportCentralMdocReader(
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(),
            peripheralManager = peripheralManager,
            uuid = serviceUuid,
        )

        reader.advertise()
        val readerOpenJob = async(start = CoroutineStart.UNDISPATCHED) { reader.open(eReaderKey) }
        val mdocOpenJob = async { mdoc.open(eReaderKey) }
        readerOpenJob.await()
        mdocOpenJob.await()

        assertEquals(MdocTransport.State.CONNECTED, mdoc.state.value)
        assertEquals(MdocTransport.State.CONNECTED, reader.state.value)
        assertTrue(
            mdoc.stats.warnings.any { it.code == TransportWarningCode.BLE_IDENT_NOT_SET }
        )

        val payload = ByteString(10, 20, 30)
        mdoc.sendMessage(payload)
        assertEquals(payload, reader.waitForMessage())

        mdoc.close()
        reader.close()
    }

    /**
     * Verifies that when a GATT-server reader exposes `Ident` with an empty or all-zero value,
     * [BleCentralManagerImpl] records [TransportWarningCode.BLE_IDENT_NOT_SET] and continues cleanly.
     */
    @Test
    fun centralManagerContinuesWithWarningWhenPeripheralReturnsEmptyOrZeroIdent() = runTest {
        for (identOverride in listOf(ByteString(), ByteString(ByteArray(16)))) {
            val bridge = PairedBleHalBridge(overrideIdentValue = identOverride)
            val centralManager = BleCentralManagerImpl(
                hal = bridge.centralHal,
                postScanDelay = Duration.ZERO,
            )
            val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)

            val mdoc = BleTransportCentralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(),
                centralManager = centralManager,
                uuid = serviceUuid,
                psm = null,
            )
            val reader = BleTransportCentralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(),
                peripheralManager = peripheralManager,
                uuid = serviceUuid,
            )

            reader.advertise()
            val readerOpenJob = async(start = CoroutineStart.UNDISPATCHED) { reader.open(eReaderKey) }
            val mdocOpenJob = async { mdoc.open(eReaderKey) }
            readerOpenJob.await()
            mdocOpenJob.await()

            assertEquals(MdocTransport.State.CONNECTED, mdoc.state.value)
            assertTrue(
                mdoc.stats.warnings.any { it.code == TransportWarningCode.BLE_IDENT_NOT_SET }
            )

            mdoc.close()
            reader.close()
        }
    }

    /**
     * Verifies scan timeout restart, connection retry loop, service discovery retry loop, and L2CAP connect retry loop
     * in [BleCentralManagerImpl].
     */
    @Test
    fun centralManagerRetriesScanConnectDiscoverServicesAndL2cap() = runTest {
        var scanStarts = 0
        var connectAttempts = 0
        var discoverServicesAttempts = 0
        var l2capAttempts = 0

        val pipeToCentral = Channel<ByteString>(Channel.UNLIMITED)
        val pipeToPeripheral = Channel<ByteString>(Channel.UNLIMITED)
        val fakeL2capChannel = InMemoryBleL2capChannel(incoming = pipeToCentral, outgoing = pipeToPeripheral)

        val hal = object : BleCentralHal {
            lateinit var cb: BleCentralHal.Callback
            override var isConnected: Boolean = false

            override fun setCallback(callback: BleCentralHal.Callback) {
                cb = callback
            }

            override fun waitForPowerOn() {
                cb.onPowerOn(null)
            }

            override fun startScan(serviceUuid: Uuid) {
                scanStarts++
                // Only discover on the 2nd scan attempt (1st scan times out)
                if (scanStarts >= 2) {
                    cb.onPeripheralDiscovered()
                }
            }

            override fun stopScan() {}
            override fun onScanStoppedAfterDiscovery() {}

            override fun connectToPeripheral() {
                connectAttempts++
                // Fail first 2 connect attempts via onDisconnected, succeed on 3rd.
                // On Android, a failed BluetoothGatt connection attempt can fire
                // onConnectionStateChange(..., STATE_DISCONNECTED) twice in quick succession
                // (e.g. status=147 followed by status=133 when unregistering). Fire
                // onDisconnected() twice on attempt 1 to verify the duplicate callback
                // is ignored while connectToPeripheral() is retrying.
                if (connectAttempts == 1) {
                    cb.onDisconnected()
                    cb.onDisconnected()
                } else if (connectAttempts == 2) {
                    cb.onDisconnected()
                } else {
                    isConnected = true
                    cb.onConnected()
                }
            }

            override fun requestMtu(mtu: Int) {
                cb.onMtuChanged(250, null)
            }

            override fun discoverServices(serviceUuid: Uuid) {
                discoverServicesAttempts++
                if (discoverServicesAttempts == 1) {
                    cb.onServicesDiscovered(hasTargetService = false, error = IllegalStateException("GATT busy"))
                } else if (discoverServicesAttempts == 2) {
                    cb.onServicesDiscovered(hasTargetService = false, error = null)
                } else {
                    cb.onServicesDiscovered(hasTargetService = true, error = null)
                }
            }

            override fun discoverCharacteristics(
                stateCharacteristicUuid: Uuid,
                client2ServerCharacteristicUuid: Uuid,
                server2ClientCharacteristicUuid: Uuid,
                identCharacteristicUuid: Uuid?,
                l2capCharacteristicUuid: Uuid?
            ) {
                cb.onCharacteristicsDiscovered(maxWriteSize = null, hasL2capCharacteristic = false, error = null)
            }

            override fun readCharacteristic(uuid: Uuid) {}
            override fun enableNotifications(characteristicUuid: Uuid) {}
            override fun writeCharacteristic(uuid: Uuid, value: ByteString) {}

            override fun connectL2cap(psm: Int) {
                l2capAttempts++
                if (l2capAttempts < 3) {
                    cb.onL2capConnected(null, IllegalStateException("L2CAP connect failed"))
                } else {
                    cb.onL2capConnected(fakeL2capChannel, null)
                }
            }

            override fun closeConnectedL2capAttempt() {}
            override fun close() {
                fakeL2capChannel.close()
            }
        }

        val manager = BleCentralManagerImpl(
            hal = hal,
            scanRestartTimeout = 100.milliseconds,
            postScanDelay = 10.milliseconds,
            maxConnectRetries = 5,
            connectRetryDelay = 10.milliseconds,
            maxDiscoverServicesRetries = 5,
            discoverServicesRetryDelay = 10.milliseconds,
            l2capConnectTimeout = 100.milliseconds,
            maxL2capConnectRetries = 5,
            l2capRetryInitialDelay = 10.milliseconds,
            l2capRetryMaxDelay = 50.milliseconds
        )
        var unexpectedError: Throwable? = null
        manager.setCallbacks(onError = { unexpectedError = it }, onClosed = {})
        manager.setUuids(
            stateCharacteristicUuid = Uuid.fromULongs(1UL, 1UL),
            client2ServerCharacteristicUuid = Uuid.fromULongs(1UL, 2UL),
            server2ClientCharacteristicUuid = Uuid.fromULongs(1UL, 3UL),
            identCharacteristicUuid = null,
            l2capUuid = null
        )

        manager.waitForPowerOn()
        manager.waitForPeripheralWithUuid(serviceUuid)
        assertEquals(2, scanStarts)

        manager.connectToPeripheral()
        assertEquals(3, connectAttempts)
        assertNull(unexpectedError)

        manager.requestMtu()
        assertEquals(247, manager.maxCharacteristicSize)

        manager.peripheralDiscoverServices(serviceUuid)
        assertEquals(3, discoverServicesAttempts)

        manager.peripheralDiscoverCharacteristics()

        manager.connectL2cap(128)
        assertEquals(3, l2capAttempts)
        assertTrue(manager.usingL2cap)

        manager.close()
    }

    /**
     * Verifies error handling in [BleCentralManagerImpl] and [BlePeripheralManagerImpl] for invalid MTU,
     * malformed incoming GATT chunks, and reading `Ident` before `setESenderKey` is called.
     */
    @Test
    fun errorConditionsOnMtuInvalidChunksAndUnsetIdent() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)
        val identUuid = Uuid.fromULongs(1UL, 4UL)

        val bridge = PairedBleHalBridge(negotiatedMtu = 15) // MTU < 22 is invalid!
        val centralManager = BleCentralManagerImpl(hal = bridge.centralHal, postScanDelay = Duration.ZERO)
        var centralError: Throwable? = null
        centralManager.setCallbacks(onError = { centralError = it }, onClosed = {})
        centralManager.setUuids(stateUuid, c2sUuid, s2cUuid, identUuid, null)

        assertFailsWith<IllegalStateException> {
            centralManager.requestMtu()
        }

        // Malformed empty chunk and invalid header byte (0x05) on central's Server2Client characteristic
        bridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, ByteString())
        assertNotNull(centralError)
        centralError = null
        bridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, ByteString(0x05, 0x01))
        assertNotNull(centralError)

        // Peripheral receiving read request for Ident before setESenderKey() is called rejects the read
        // (statusSuccess = false) without failing the peripheral transport, allowing the central to retry
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
        var peripheralError: Throwable? = null
        peripheralManager.setCallbacks(onError = { peripheralError = it }, onClosed = {})
        peripheralManager.setUuids(stateUuid, c2sUuid, s2cUuid, identUuid, null, false)

        // Default maxCharacteristicSize when MTU is not negotiated is 20 (23 - 3)
        assertEquals(20, peripheralManager.maxCharacteristicSize)

        bridge.peripheralHal.halCallback.onCharacteristicReadRequest(1, identUuid)
        assertNull(peripheralError)
        assertEquals(false, bridge.peripheralHal.lastReadResponseStatusSuccess)

        // Reading an unexpected characteristic rejects the read via sendReadResponse(statusSuccess = false)
        // and records BLE_UNEXPECTED_CALLBACK rather than stalling the ATT bearer.
        bridge.peripheralHal.lastReadResponseStatusSuccess = null
        bridge.peripheralHal.halCallback.onCharacteristicReadRequest(2, stateUuid)
        assertEquals(false, bridge.peripheralHal.lastReadResponseStatusSuccess)
        assertTrue(
            peripheralManager.warnings.contains(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
        )

        // Pre-Start malformed Client2Server write is ignored without failing the peripheral.
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(c2sUuid, ByteString(0x09, 0x01), null)
        assertNull(peripheralError)

        // Once the central starts the session (State=0x01), malformed Client2Server chunk triggers onError.
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            stateUuid,
            ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            null
        )
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(c2sUuid, ByteString(0x09, 0x01), null)
        assertNotNull(peripheralError)

        centralManager.close()
        peripheralManager.close()
    }

    /**
     * Verifies that [BleCentralManagerImpl] throws [IllegalStateException] once `maxConnectRetries`,
     * `maxDiscoverServicesRetries`, or `maxL2capConnectRetries` are exhausted, and that L2CAP connection
     * timeouts invoke [BleCentralHal.closeConnectedL2capAttempt] on each timed-out attempt.
     */
    @Test
    fun retryExhaustionAndL2capConnectTimeout() = runTest {
        var connectAttempts = 0
        var discoverServicesAttempts = 0
        var l2capAttempts = 0
        var closeL2capAttemptCalls = 0

        val hal = object : BleCentralHal {
            lateinit var cb: BleCentralHal.Callback
            override var isConnected: Boolean = false

            override fun setCallback(callback: BleCentralHal.Callback) {
                cb = callback
            }

            override fun waitForPowerOn() {
                cb.onPowerOn(null)
            }

            override fun startScan(serviceUuid: Uuid) {
                cb.onPeripheralDiscovered()
            }

            override fun stopScan() {}
            override fun onScanStoppedAfterDiscovery() {}

            override fun connectToPeripheral() {
                connectAttempts++
                cb.onDisconnected()
            }

            override fun requestMtu(mtu: Int) {
                cb.onMtuChanged(250, null)
            }

            override fun discoverServices(serviceUuid: Uuid) {
                discoverServicesAttempts++
                cb.onServicesDiscovered(hasTargetService = false, error = null)
            }

            override fun discoverCharacteristics(
                stateCharacteristicUuid: Uuid,
                client2ServerCharacteristicUuid: Uuid,
                server2ClientCharacteristicUuid: Uuid,
                identCharacteristicUuid: Uuid?,
                l2capCharacteristicUuid: Uuid?
            ) {
                cb.onCharacteristicsDiscovered(maxWriteSize = null, hasL2capCharacteristic = false, error = null)
            }

            override fun readCharacteristic(uuid: Uuid) {}
            override fun enableNotifications(characteristicUuid: Uuid) {}
            override fun writeCharacteristic(uuid: Uuid, value: ByteString) {}

            override fun connectL2cap(psm: Int) {
                l2capAttempts++
                // Do not call cb.onL2capConnected so that withTimeoutOrNull(l2capConnectTimeout) expires!
            }

            override fun closeConnectedL2capAttempt() {
                closeL2capAttemptCalls++
            }

            override fun close() {}
        }

        val manager = BleCentralManagerImpl(
            hal = hal,
            postScanDelay = Duration.ZERO,
            maxConnectRetries = 2,
            connectRetryDelay = 10.milliseconds,
            maxDiscoverServicesRetries = 2,
            discoverServicesRetryDelay = 10.milliseconds,
            l2capConnectTimeout = 50.milliseconds,
            maxL2capConnectRetries = 3,
            l2capRetryInitialDelay = 10.milliseconds,
            l2capRetryMaxDelay = 30.milliseconds
        )
        manager.setCallbacks(onError = {}, onClosed = {})
        manager.setUuids(
            stateCharacteristicUuid = Uuid.fromULongs(1UL, 1UL),
            client2ServerCharacteristicUuid = Uuid.fromULongs(1UL, 2UL),
            server2ClientCharacteristicUuid = Uuid.fromULongs(1UL, 3UL),
            identCharacteristicUuid = null,
            l2capUuid = null
        )

        // 1 initial attempt + 2 retries = 3 attempts before throwing
        val connectError = assertFailsWith<IllegalStateException> {
            manager.connectToPeripheral()
        }
        assertEquals("Failed connecting to peripheral", connectError.message)
        assertEquals(3, connectAttempts)

        // 1 initial attempt + 2 retries = 3 attempts before throwing
        val discoverError = assertFailsWith<IllegalStateException> {
            manager.peripheralDiscoverServices(serviceUuid)
        }
        assertEquals("No service with the given UUID", discoverError.message)
        assertEquals(3, discoverServicesAttempts)

        // 3 timed-out L2CAP attempts before throwing; each attempt calls closeConnectedL2capAttempt()
        val l2capError = assertFailsWith<IllegalStateException> {
            manager.connectL2cap(128)
        }
        assertEquals("Failed L2CAP connection after 3 attempts", l2capError.message)
        assertEquals(3, l2capAttempts)
        assertEquals(3, closeL2capAttemptCalls)
        assertFalse(manager.usingL2cap)

        manager.close()
    }

    /**
     * Verifies that when an open [BleL2capChannel] hits EOF (`read()` returns `-1`) mid-session,
     * [readFromL2capChannel] invokes `onError` and transitions the transport to [MdocTransport.State.FAILED].
     */
    @Test
    fun l2capMidSessionEofTriggersOnErrorAndFailsTransport() = runTest {
        withContext(Dispatchers.Default) {
            val bridge = PairedBleHalBridge(publishedL2capPsm = 192)
            val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
            val centralManager = BleCentralManagerImpl(
                hal = bridge.centralHal,
                postScanDelay = Duration.ZERO
            )

            val mdoc = BleTransportPeripheralMdoc(
                role = MdocRole.MDOC,
                options = MdocTransportOptions(bleUseL2CAP = true),
                peripheralManager = peripheralManager,
                uuid = serviceUuid
            )
            val reader = BleTransportPeripheralMdocReader(
                role = MdocRole.MDOC_READER,
                options = MdocTransportOptions(bleUseL2CAP = true),
                centralManager = centralManager,
                uuid = serviceUuid,
                psm = null
            )

            mdoc.advertise()
            val mdocOpenJob = async(start = CoroutineStart.UNDISPATCHED) { mdoc.open(eDeviceKey) }
            val readerOpenJob = async { reader.open(eDeviceKey) }
            mdocOpenJob.await()
            readerOpenJob.await()

            val msg = ByteString(1, 2, 3)
            reader.sendMessage(msg)
            assertEquals(msg, withTimeout(5.seconds) { mdoc.waitForMessage() })

            // Simulate remote L2CAP socket closing while mdoc is waiting for the next message
            supervisorScope {
                val waitJob = async(start = CoroutineStart.UNDISPATCHED) { mdoc.waitForMessage() }
                bridge.lastCentralL2capChannel?.close()
                assertFailsWith<MdocTransportException> {
                    withTimeout(5.seconds) { waitJob.await() }
                }
            }
            assertEquals(MdocTransport.State.FAILED, mdoc.state.value)

            // Calling waitForMessage() when already in State.FAILED also throws MdocTransportException
            assertFailsWith<MdocTransportException> {
                mdoc.waitForMessage()
            }

            mdoc.close()
            reader.close()
        }
    }

    /**
     * Verifies that [BleCentralManagerImpl] rejects a non-4-byte L2CAP PSM characteristic payload,
     * and that both [BleCentralManagerImpl] and [BlePeripheralManagerImpl] apply and cap (at 512 bytes)
     * the platform-reported `maxWriteSize` / `maxWriteSizeForCentral` (used on iOS where CoreBluetooth
     * reports maximum write length via `CBPeripheral` / `CBCentral`).
     */
    @Test
    fun malformedL2capPsmAndMaxWriteSizeOverrides() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)
        val l2capUuid = Uuid.fromULongs(1UL, 5UL)

        var reportedMaxWriteSize: Int? = 180
        var l2capReadPayload: ByteString = ByteString(0x01, 0x02) // Invalid 2-byte PSM (must be 4 bytes)

        val centralHal = object : BleCentralHal {
            lateinit var cb: BleCentralHal.Callback
            override var isConnected: Boolean = true

            override fun setCallback(callback: BleCentralHal.Callback) {
                cb = callback
            }

            override fun waitForPowerOn() {}
            override fun startScan(serviceUuid: Uuid) {}
            override fun stopScan() {}
            override fun onScanStoppedAfterDiscovery() {}
            override fun connectToPeripheral() {}
            override fun requestMtu(mtu: Int) {}
            override fun discoverServices(serviceUuid: Uuid) {}

            override fun discoverCharacteristics(
                stateCharacteristicUuid: Uuid,
                client2ServerCharacteristicUuid: Uuid,
                server2ClientCharacteristicUuid: Uuid,
                identCharacteristicUuid: Uuid?,
                l2capCharacteristicUuid: Uuid?
            ) {
                cb.onCharacteristicsDiscovered(
                    maxWriteSize = reportedMaxWriteSize,
                    hasL2capCharacteristic = true,
                    error = null
                )
            }

            override fun readCharacteristic(uuid: Uuid) {
                cb.onCharacteristicRead(uuid, l2capReadPayload, null)
            }

            override fun enableNotifications(characteristicUuid: Uuid) {}
            override fun writeCharacteristic(uuid: Uuid, value: ByteString) {}
            override fun connectL2cap(psm: Int) {}
            override fun closeConnectedL2capAttempt() {}
            override fun close() {}
        }

        val centralManager = BleCentralManagerImpl(hal = centralHal, postScanDelay = Duration.ZERO)
        centralManager.setCallbacks(onError = {}, onClosed = {})
        centralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, l2capUuid)

        // 1. 2-byte L2CAP PSM payload throws IllegalStateException
        val psmError = assertFailsWith<IllegalStateException> {
            centralManager.peripheralDiscoverCharacteristics()
        }
        assertEquals("onCharacteristicRead: Expected four bytes for PSM, got 2", psmError.message)
        assertEquals(180, centralManager.maxCharacteristicSize)

        // 2. Valid 4-byte PSM and maxWriteSize > 512 is capped at 512
        reportedMaxWriteSize = 1024
        l2capReadPayload = encodeL2capPsm(256)
        centralManager.peripheralDiscoverCharacteristics()
        assertEquals(512, centralManager.maxCharacteristicSize)
        assertEquals(256, centralManager.l2capPsm)

        // 3. Peripheral maxWriteSizeForCentral override and 512-byte cap
        val bridge = PairedBleHalBridge()
        val peripheralManager1 = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
        peripheralManager1.setCallbacks(onError = {}, onClosed = {})
        peripheralManager1.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = 220
        )
        assertEquals(220, peripheralManager1.maxCharacteristicSize)

        val peripheralManager2 = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
        peripheralManager2.setCallbacks(onError = {}, onClosed = {})
        peripheralManager2.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
        val waitJob = async { peripheralManager2.waitForStateCharacteristicWriteOrL2CAPClient() }
        testScheduler.runCurrent()
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = 900
        )
        waitJob.await()
        assertEquals(512, peripheralManager2.maxCharacteristicSize)

        centralManager.close()
        peripheralManager1.close()
        peripheralManager2.close()
    }

    /**
     * Verifies that if the OS Bluetooth stack fails to deliver [BlePeripheralHal.Callback.onMtuChanged]
     * to [BlePeripheralManagerImpl] (leaving `negotiatedMtu == -1`), receiving a `Client2Server`
     * write larger than the 20-byte default payload infers the negotiated MTU (`chunk.size + 3`)
     * and updates `maxCharacteristicSize` for both incoming chunk validation and subsequent
     * `Server2Client` notifications.
     */
    @Test
    fun peripheralInfersMtuFromClient2ServerWriteWhenMtuCallbackMissed() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)

        val bridge = PairedBleHalBridge()
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
        peripheralManager.setCallbacks(onError = {}, onClosed = {})
        peripheralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)

        // Before any MTU callback or large write, maxCharacteristicSize defaults to 20 (MTU 23 - 3)
        assertEquals(20, peripheralManager.maxCharacteristicSize)

        // Start session without an MTU callback before Client2Server chunks arrive
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = null
        )

        // A 512-byte continuation chunk (0x01 + 511 payload bytes) arrives on Client2Server
        val firstChunk = ByteString(ByteArray(512) { if (it == 0) 0x01 else 0x42 })
        val finalChunk = ByteString(ByteArray(100) { if (it == 0) 0x00 else 0x43 })
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = firstChunk,
            maxWriteSizeForCentral = null
        )
        assertEquals(512, peripheralManager.maxCharacteristicSize)

        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = finalChunk,
            maxWriteSizeForCentral = null
        )
        val received = withTimeout(5.seconds) { peripheralManager.incomingMessages.receive() }
        assertEquals(511 + 99, received.size)

        peripheralManager.close()
    }

    /**
     * Verifies retries for [BleCentralHal.Callback.onScanFailed], [BleCentralManagerImpl.requestMtu]
     * retry and 23-byte default MTU fallback (with [TransportWarningCode.BLE_MTU_NOT_NEGOTIATED]),
     * and retries for [BleCentralManagerImpl.peripheralDiscoverCharacteristics],
     * `L2CAP` PSM characteristic reads, and [BleCentralManagerImpl.subscribeToCharacteristics].
     */
    @Test
    fun scanFailureRetriesMtuFallbackAndGattStepRetries() = runTest {
        var scanAttempts = 0
        var mtuAttempts = 0
        var failAllMtuAttempts = false
        var discoverCharsAttempts = 0
        var readL2capAttempts = 0
        val descriptorWriteAttemptsByUuid = mutableMapOf<Uuid, Int>()
        var writeStateStartAttempts = 0

        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)
        val l2capUuid = Uuid.fromULongs(1UL, 5UL)

        val hal = object : BleCentralHal {
            lateinit var cb: BleCentralHal.Callback
            override var isConnected: Boolean = false

            override fun setCallback(callback: BleCentralHal.Callback) {
                cb = callback
            }

            override fun waitForPowerOn() = cb.onPowerOn(null)

            override fun startScan(serviceUuid: Uuid) {
                scanAttempts++
                if (scanAttempts <= 2) {
                    cb.onScanFailed(IllegalStateException("SCAN_FAILED_APPLICATION_REGISTRATION_FAILED ($scanAttempts)"))
                } else {
                    cb.onPeripheralDiscovered()
                }
            }

            override fun stopScan() {}
            override fun onScanStoppedAfterDiscovery() {}

            override fun connectToPeripheral() {
                isConnected = true
                cb.onConnected()
            }

            override fun requestMtu(mtu: Int) {
                mtuAttempts++
                if (failAllMtuAttempts || mtuAttempts == 1) {
                    cb.onMtuChanged(23, IllegalStateException("MTU exchange failed ($mtuAttempts)"))
                } else {
                    cb.onMtuChanged(247, null)
                }
            }

            override fun discoverServices(serviceUuid: Uuid) {
                cb.onServicesDiscovered(hasTargetService = true, error = null)
            }

            override fun discoverCharacteristics(
                stateCharacteristicUuid: Uuid,
                client2ServerCharacteristicUuid: Uuid,
                server2ClientCharacteristicUuid: Uuid,
                identCharacteristicUuid: Uuid?,
                l2capCharacteristicUuid: Uuid?
            ) {
                discoverCharsAttempts++
                if (discoverCharsAttempts <= 2) {
                    cb.onCharacteristicsDiscovered(null, false, IllegalStateException("Discover chars failed ($discoverCharsAttempts)"))
                } else {
                    cb.onCharacteristicsDiscovered(null, true, null)
                }
            }

            override fun readCharacteristic(uuid: Uuid) {
                if (uuid == l2capUuid) {
                    readL2capAttempts++
                    if (readL2capAttempts <= 2) {
                        cb.onCharacteristicRead(uuid, null, IllegalStateException("Read L2CAP failed ($readL2capAttempts)"))
                    } else {
                        cb.onCharacteristicRead(uuid, ByteString(0x00, 0x00, 0x00, 0x80.toByte()), null)
                    }
                }
            }

            override fun enableNotifications(characteristicUuid: Uuid) {
                val attempt = (descriptorWriteAttemptsByUuid[characteristicUuid] ?: 0) + 1
                descriptorWriteAttemptsByUuid[characteristicUuid] = attempt
                if (attempt <= 2) {
                    cb.onDescriptorWrite(characteristicUuid, IllegalStateException("CCCD write failed ($attempt)"))
                } else {
                    cb.onDescriptorWrite(characteristicUuid, null)
                }
            }

            override fun writeCharacteristic(uuid: Uuid, value: ByteString) {
                if (uuid == stateUuid && value == ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte())) {
                    writeStateStartAttempts++
                    if (writeStateStartAttempts <= 2) {
                        cb.onCharacteristicWrite(uuid, IllegalStateException("State=0x01 write failed ($writeStateStartAttempts)"))
                        return
                    }
                }
                cb.onCharacteristicWrite(uuid, null)
            }

            override fun connectL2cap(psm: Int) {}
            override fun closeConnectedL2capAttempt() {}
            override fun close() {
                isConnected = false
            }
        }

        val manager = BleCentralManagerImpl(
            hal = hal,
            postScanDelay = Duration.ZERO,
            scanFailureRetryDelay = 10.milliseconds,
            discoverServicesRetryDelay = 10.milliseconds
        )
        manager.setCallbacks(onError = {}, onClosed = {})
        manager.setUuids(stateUuid, c2sUuid, s2cUuid, null, l2capUuid)

        manager.waitForPowerOn()
        manager.waitForPeripheralWithUuid(serviceUuid)
        assertEquals(3, scanAttempts)
        assertEquals(2, manager.numScanRestarts)

        manager.connectToPeripheral()

        // First requestMtu: fails attempt 1, succeeds on retry attempt 2 with MTU 247
        manager.requestMtu()
        assertEquals(2, mtuAttempts)
        assertEquals(1, manager.numMtuRequestRetries)
        assertEquals(247, manager.negotiatedMtu)
        assertEquals(244, manager.maxCharacteristicSize)
        assertTrue(manager.warnings.isEmpty())

        // Second requestMtu with failAllMtuAttempts = true: fails both attempts and falls back to 23-byte MTU
        mtuAttempts = 0
        failAllMtuAttempts = true
        manager.requestMtu()
        assertEquals(2, mtuAttempts)
        assertEquals(2, manager.numMtuRequestRetries)
        assertEquals(23, manager.negotiatedMtu)
        assertEquals(20, manager.maxCharacteristicSize)
        assertEquals(listOf(TransportWarning(TransportWarningCode.BLE_MTU_NOT_NEGOTIATED)), manager.warnings)

        manager.peripheralDiscoverServices(serviceUuid)
        manager.peripheralDiscoverCharacteristics()
        assertEquals(3, discoverCharsAttempts)
        assertEquals(2, manager.numCharacteristicDiscoveryRetries)
        assertEquals(3, readL2capAttempts)
        assertEquals(2, manager.numCharacteristicReadRetries)
        assertEquals(128, manager.l2capPsm)

        manager.subscribeToCharacteristics()
        assertEquals(3, descriptorWriteAttemptsByUuid[stateUuid])
        assertEquals(3, descriptorWriteAttemptsByUuid[s2cUuid])
        assertEquals(4, manager.numDescriptorWriteRetries)

        manager.writeToStateCharacteristic(BleTransportConstants.STATE_CHARACTERISTIC_START)
        assertEquals(3, writeStateStartAttempts)

        manager.close()
    }

    /**
     * Verifies that when a mid-handshake disconnect occurs before `State = 0x01` (or L2CAP
     * connection completion), both [BleCentralManagerImpl] and [BlePeripheralManagerImpl] reset
     * their per-connection GATT state (`negotiatedMtu`, `maxCharacteristicSize`, `l2capPsm`, and
     * `incomingMessage` reassembly buffers) without failing the peripheral transport.
     */
    @Test
    fun midHandshakeDisconnectResetsPerConnectionStateOnCentralAndPeripheral() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)
        val l2capUuid = Uuid.fromULongs(1UL, 5UL)

        val bridge = PairedBleHalBridge()
        var peripheralError: Throwable? = null
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
        peripheralManager.setCallbacks(onError = { peripheralError = it }, onClosed = {})
        peripheralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, l2capUuid, false)

        // Connection 1 on peripheral: negotiates MTU 515, attempts a pre-Start Client2Server chunk
        // (ignored), then disconnects BEFORE State = 0x01 is written.
        bridge.peripheralHal.halCallback.onMtuChanged(515)
        assertEquals(515, peripheralManager.negotiatedMtu)
        assertEquals(512, peripheralManager.maxCharacteristicSize)
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = ByteString(0x01, 0xAA.toByte(), 0xBB.toByte()),
            maxWriteSizeForCentral = null
        )
        bridge.peripheralHal.halCallback.onCentralDisconnected()
        // Peripheral must NOT report an error and must reset MTU and partial incomingMessage buffer.
        assertEquals(null, peripheralError)
        assertEquals(null, peripheralManager.negotiatedMtu)
        assertEquals(20, peripheralManager.maxCharacteristicSize)

        // When Connection 2 starts (State=0x01) and sends a single final chunk (0x00, 0xCC), it must
        // NOT include any stale bytes from Connection 1.
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = null
        )
        bridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = ByteString(0x00, 0xCC.toByte()),
            maxWriteSizeForCentral = null
        )
        val received = withTimeout(5.seconds) { peripheralManager.incomingMessages.receive() }
        assertEquals(ByteString(0xCC.toByte()), received)

        peripheralManager.close()
    }

    /**
     * Verifies that when a central connects and reads the `Ident` characteristic before the
     * peripheral has called [BlePeripheralManager.setESenderKeyBytes], the peripheral rejects the read
     * without failing the transport and the central retries `checkReaderIdentMatches` until
     * `setESenderKey` is called.
     */
    @Test
    fun centralRetriesIdentReadUntilPeripheralSetsESenderKey() = runTest {
        val bridge = PairedBleHalBridge()
        val centralManager = BleCentralManagerImpl(
            hal = bridge.centralHal,
            postScanDelay = Duration.ZERO,
            discoverServicesRetryDelay = 50.milliseconds
        )
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)

        val mdoc = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(bleUseL2CAP = false),
            centralManager = centralManager,
            uuid = serviceUuid,
            psm = null
        )
        val reader = BleTransportCentralMdocReader(
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(bleUseL2CAP = false),
            peripheralManager = peripheralManager,
            uuid = serviceUuid
        )

        // Reader starts advertising before open(eReaderKey) is called
        reader.advertise()

        // Start mdoc.open(eReaderKey) first and run until it attempts to read Ident and hits the first failure
        val mdocOpenJob = async(start = CoroutineStart.UNDISPATCHED) { mdoc.open(eReaderKey) }
        runCurrent()
        assertEquals(false, bridge.peripheralHal.lastReadResponseStatusSuccess)

        // Now call reader.open(eReaderKey) which sets eSenderKey on peripheralManager; mdoc's retry succeeds
        val readerOpenJob = async(start = CoroutineStart.UNDISPATCHED) { reader.open(eReaderKey) }
        mdocOpenJob.await()
        readerOpenJob.await()

        assertEquals(MdocTransport.State.CONNECTED, mdoc.state.value)
        assertEquals(MdocTransport.State.CONNECTED, reader.state.value)
        assertEquals(true, bridge.peripheralHal.lastReadResponseStatusSuccess)

        mdoc.close()
        reader.close()
    }

    /**
     * Verifies that if the BLE link disconnects mid-handshake (after `onConnected()` has fired)
     * during GATT setup (`requestMtu`, `peripheralDiscoverServices`, `peripheralDiscoverCharacteristics`,
     * `checkReaderIdentMatches`, `subscribeToCharacteristics`) or during `connectL2cap` (when
     * `requireL2capPeripheralConnectedFirst = true`), the transport reconnects and completes `open()`.
     */
    @Test
    fun midHandshakeDisconnectRecoversAndReconnects() = runTest {
        var disconnectOnFirstMtu = true
        var disconnectOnFirstDiscoverServices = true
        var disconnectOnFirstL2cap = true

        val bridge = PairedBleHalBridge(publishedL2capPsm = 192)
        val wrappingCentralHal = object : BleCentralHal by bridge.centralHal {
            lateinit var cb: BleCentralHal.Callback

            override fun setCallback(callback: BleCentralHal.Callback) {
                cb = callback
                bridge.centralHal.setCallback(callback)
            }

            override fun requestMtu(mtu: Int) {
                if (disconnectOnFirstMtu) {
                    disconnectOnFirstMtu = false
                    bridge.centralHal.isConnected = false
                    cb.onDisconnected()
                } else {
                    bridge.centralHal.requestMtu(mtu)
                }
            }

            override fun discoverServices(serviceUuid: Uuid) {
                if (disconnectOnFirstDiscoverServices) {
                    disconnectOnFirstDiscoverServices = false
                    bridge.centralHal.isConnected = false
                    cb.onDisconnected()
                } else {
                    bridge.centralHal.discoverServices(serviceUuid)
                }
            }

            override fun connectL2cap(psm: Int) {
                if (disconnectOnFirstL2cap) {
                    disconnectOnFirstL2cap = false
                    bridge.centralHal.isConnected = false
                    cb.onDisconnected()
                } else {
                    bridge.centralHal.connectL2cap(psm)
                }
            }
        }

        val centralManager = BleCentralManagerImpl(
            hal = wrappingCentralHal,
            postScanDelay = Duration.ZERO,
            connectRetryDelay = 10.milliseconds,
            l2capRetryInitialDelay = 10.milliseconds,
            requireL2capPeripheralConnectedFirst = true
        )
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)

        val mdoc = BleTransportCentralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(bleUseL2CAP = true),
            centralManager = centralManager,
            uuid = serviceUuid,
            psm = null
        )
        val reader = BleTransportCentralMdocReader(
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(bleUseL2CAP = true),
            peripheralManager = peripheralManager,
            uuid = serviceUuid
        )

        reader.advertise()
        val readerOpenJob = async(start = CoroutineStart.UNDISPATCHED) { reader.open(eReaderKey) }
        val mdocOpenJob = async { mdoc.open(eReaderKey) }
        readerOpenJob.await()
        mdocOpenJob.await()

        assertEquals(MdocTransport.State.CONNECTED, mdoc.state.value)
        assertEquals(MdocTransport.State.CONNECTED, reader.state.value)
        // 2 mid-handshake GATT disconnects + 1 reconnect during L2CAP retry = 3 GATT connect retries
        assertEquals(3, centralManager.numGattConnectRetries)
        assertEquals(1, centralManager.numL2capConnectRetries)

        mdoc.close()
        reader.close()
    }

    @Test
    fun gattIncomingMessageExceedingMaxBytesFailsCentralAndPeripheral() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)

        val centralBridge = PairedBleHalBridge()
        var centralError: Throwable? = null
        val centralManager = BleCentralManagerImpl(hal = centralBridge.centralHal, postScanDelay = Duration.ZERO)
        centralManager.setCallbacks(onError = { centralError = it }, onClosed = {})
        centralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null)

        val oneMibContinuationChunk = ByteString(ByteArray(1024 * 1024 + 1) { 0x01 })
        repeat(16) {
            centralBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, oneMibContinuationChunk)
        }
        assertNull(centralError)
        centralBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, ByteString(0x01, 0x02))
        assertNotNull(centralError)
        centralManager.close()

        val peripheralBridge = PairedBleHalBridge()
        var peripheralError: Throwable? = null
        val peripheralManager = BlePeripheralManagerImpl(hal = peripheralBridge.peripheralHal)
        peripheralManager.setCallbacks(onError = { peripheralError = it }, onClosed = {})
        peripheralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = 512,
        )
        repeat(16) {
            peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = oneMibContinuationChunk,
                maxWriteSizeForCentral = null,
            )
        }
        assertNull(peripheralError)
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = ByteString(0x01, 0x02),
            maxWriteSizeForCentral = null,
        )
        assertNotNull(peripheralError)
        peripheralManager.close()
    }

    @Test
    fun gattIncomingQueueOverflowTriggersErrorOnCentralAndPeripheral() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)

        val centralBridge = PairedBleHalBridge()
        var centralError: Throwable? = null
        val centralManager = BleCentralManagerImpl(hal = centralBridge.centralHal, postScanDelay = Duration.ZERO)
        centralManager.setCallbacks(onError = { centralError = it }, onClosed = {})
        centralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null)

        val smallFinalChunk = ByteString(0x00, 0x42)
        repeat(BleTransportConstants.MAX_INCOMING_MESSAGES) {
            centralBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, smallFinalChunk)
        }
        assertNull(centralError)
        centralBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, smallFinalChunk)
        assertNotNull(centralError)
        centralManager.close()

        val peripheralBridge = PairedBleHalBridge()
        var peripheralError: Throwable? = null
        val peripheralManager = BlePeripheralManagerImpl(hal = peripheralBridge.peripheralHal)
        peripheralManager.setCallbacks(onError = { peripheralError = it }, onClosed = {})
        peripheralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = 512,
        )
        repeat(BleTransportConstants.MAX_INCOMING_MESSAGES) {
            peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = smallFinalChunk,
                maxWriteSizeForCentral = null,
            )
        }
        assertNull(peripheralError)
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = smallFinalChunk,
            maxWriteSizeForCentral = null,
        )
        assertNotNull(peripheralError)
        peripheralManager.close()
    }

    @Test
    fun gattIncomingQueueByteBudgetOverflowTriggersErrorOnCentralAndPeripheral() = runTest {
        val stateUuid = Uuid.fromULongs(1UL, 1UL)
        val c2sUuid = Uuid.fromULongs(1UL, 2UL)
        val s2cUuid = Uuid.fromULongs(1UL, 3UL)
        val nineMibFinalChunk = ByteString(
            ByteArray(1 + 9 * 1024 * 1024).apply {
                this[0] = 0x00
            }
        )

        // Positive control: draining the first 9 MiB message allows a second 9 MiB message on central.
        val centralBridgePositive = PairedBleHalBridge()
        var centralPositiveError: Throwable? = null
        val centralPositive = BleCentralManagerImpl(
            hal = centralBridgePositive.centralHal,
            postScanDelay = Duration.ZERO
        )
        centralPositive.setCallbacks(onError = { centralPositiveError = it }, onClosed = {})
        centralPositive.setUuids(stateUuid, c2sUuid, s2cUuid, null, null)
        centralBridgePositive.centralHal.halCallback.onCharacteristicChanged(s2cUuid, nineMibFinalChunk)
        assertEquals(9 * 1024 * 1024, centralPositive.incomingMessages.receive().size)
        centralBridgePositive.centralHal.halCallback.onCharacteristicChanged(s2cUuid, nineMibFinalChunk)
        assertEquals(9 * 1024 * 1024, centralPositive.incomingMessages.receive().size)
        assertNull(centralPositiveError)
        centralPositive.close()

        // Negative test on central: two unconsumed 9 MiB messages (> 16 MiB budget) trigger onError.
        val centralBridge = PairedBleHalBridge()
        var centralError: Throwable? = null
        val centralManager = BleCentralManagerImpl(hal = centralBridge.centralHal, postScanDelay = Duration.ZERO)
        centralManager.setCallbacks(onError = { centralError = it }, onClosed = {})
        centralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null)
        centralBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, nineMibFinalChunk)
        assertNull(centralError)
        centralBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, nineMibFinalChunk)
        assertNotNull(centralError)
        centralManager.close()

        // Positive control on peripheral: draining between 9 MiB messages succeeds.
        val peripheralBridgePositive = PairedBleHalBridge()
        var peripheralPositiveError: Throwable? = null
        val peripheralPositive = BlePeripheralManagerImpl(hal = peripheralBridgePositive.peripheralHal)
        peripheralPositive.setCallbacks(onError = { peripheralPositiveError = it }, onClosed = {})
        peripheralPositive.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
        peripheralBridgePositive.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = 512,
        )
        peripheralBridgePositive.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = nineMibFinalChunk,
            maxWriteSizeForCentral = null,
        )
        assertEquals(9 * 1024 * 1024, peripheralPositive.incomingMessages.receive().size)
        peripheralBridgePositive.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = nineMibFinalChunk,
            maxWriteSizeForCentral = null,
        )
        assertEquals(9 * 1024 * 1024, peripheralPositive.incomingMessages.receive().size)
        assertNull(peripheralPositiveError)
        peripheralPositive.close()

        // Negative test on peripheral: two unconsumed 9 MiB messages (> 16 MiB budget) trigger onError.
        val peripheralBridge = PairedBleHalBridge()
        var peripheralError: Throwable? = null
        val peripheralManager = BlePeripheralManagerImpl(hal = peripheralBridge.peripheralHal)
        peripheralManager.setCallbacks(onError = { peripheralError = it }, onClosed = {})
        peripheralManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = stateUuid,
            value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
            maxWriteSizeForCentral = 512,
        )
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = nineMibFinalChunk,
            maxWriteSizeForCentral = null,
        )
        assertNull(peripheralError)
        peripheralBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
            uuid = c2sUuid,
            value = nineMibFinalChunk,
            maxWriteSizeForCentral = null,
        )
        assertNotNull(peripheralError)
        peripheralManager.close()
    }

    @Test
    fun l2capBackpressureRespectsByteBudget() = runTest {
        val queue = BoundedIncomingMessageQueue(maxMessages = 64, maxTotalBytes = 1024L)
        val firstPayload = ByteString(ByteArray(700) { 0x11 })
        val secondPayload = ByteString(ByteArray(700) { 0x22 })

        // Direct queue reservation backpressure check.
        assertTrue(queue.tryEnqueue(firstPayload))
        assertFalse(queue.tryEnqueue(secondPayload))
        val reserveDeferred = async { queue.reserveForSend(secondPayload.size.toLong()) }
        runCurrent()
        assertFalse(reserveDeferred.isCompleted)
        assertEquals(firstPayload, queue.receive())
        reserveDeferred.await()
        queue.sendReserved(secondPayload)
        assertEquals(secondPayload, queue.receive())
        queue.close()

        // End-to-end L2CAP reader backpressure check.
        val incoming = Channel<ByteString>(Channel.UNLIMITED)
        val outgoing = Channel<ByteString>(Channel.UNLIMITED)
        val l2capChannel = InMemoryBleL2capChannel(incoming, outgoing, maxBytesPerRead = 4096)
        val l2capQueue = BoundedIncomingMessageQueue(maxMessages = 64, maxTotalBytes = 1024L)
        var readerError: Throwable? = null
        val readerJob = backgroundScope.launch {
            readFromL2capChannel(l2capChannel, l2capQueue) { readerError = it }
        }

        fun frameMessage(payload: ByteString): ByteString = buildByteString {
            appendUInt32(payload.size)
            append(payload)
        }

        incoming.send(frameMessage(firstPayload))
        incoming.send(frameMessage(secondPayload))

        val receivedFirst = withTimeout(5.seconds) { l2capQueue.receive() }
        assertEquals(firstPayload, receivedFirst)
        val receivedSecond = withTimeout(5.seconds) { l2capQueue.receive() }
        assertEquals(secondPayload, receivedSecond)
        assertNull(readerError)

        readerJob.cancel()
        l2capQueue.close()
        l2capChannel.close()
    }

    @Test
    fun gattPartialMessageIdleTimeoutTriggersErrorOnCentralAndPeripheral() = runTest {
        withContext(Dispatchers.Default) {
            val stateUuid = Uuid.fromULongs(1UL, 1UL)
            val c2sUuid = Uuid.fromULongs(1UL, 2UL)
            val s2cUuid = Uuid.fromULongs(1UL, 3UL)

            // Central positive control: final chunk arrives before timeout -> message succeeds.
            val centralPosBridge = PairedBleHalBridge()
            val centralPosError = CompletableDeferred<Throwable>()
            val centralPosManager = BleCentralManagerImpl(
                hal = centralPosBridge.centralHal,
                postScanDelay = Duration.ZERO,
                partialMessageTimeout = 50.milliseconds,
            )
            centralPosManager.setCallbacks(onError = { centralPosError.complete(it) }, onClosed = {})
            centralPosManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null)
            centralPosBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, ByteString(0x01, 0x10, 0x20))
            centralPosBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, ByteString(0x00, 0x30))
            delay(120.milliseconds)
            assertFalse(centralPosError.isCompleted)
            assertEquals(ByteString(0x10, 0x20, 0x30), centralPosManager.incomingMessages.receive())
            centralPosManager.close()

            // Central negative test: stalled continuation chunk triggers idle timeout.
            val centralNegBridge = PairedBleHalBridge()
            val centralNegError = CompletableDeferred<Throwable>()
            val centralNegManager = BleCentralManagerImpl(
                hal = centralNegBridge.centralHal,
                postScanDelay = Duration.ZERO,
                partialMessageTimeout = 50.milliseconds,
            )
            centralNegManager.setCallbacks(onError = { centralNegError.complete(it) }, onClosed = {})
            centralNegManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null)
            centralNegBridge.centralHal.halCallback.onCharacteristicChanged(s2cUuid, ByteString(0x01, 0x10, 0x20))
            val centralTimeoutError = withTimeout(5.seconds) { centralNegError.await() }
            assertTrue(centralTimeoutError.message?.contains("Timed out") == true)
            centralNegManager.close()

            // Peripheral positive control: final chunk arrives before timeout -> message succeeds.
            val peripheralPosBridge = PairedBleHalBridge()
            val peripheralPosError = CompletableDeferred<Throwable>()
            val peripheralPosManager = BlePeripheralManagerImpl(
                hal = peripheralPosBridge.peripheralHal,
                partialMessageTimeout = 50.milliseconds,
            )
            peripheralPosManager.setCallbacks(onError = { peripheralPosError.complete(it) }, onClosed = {})
            peripheralPosManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
            peripheralPosBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
                maxWriteSizeForCentral = 512,
            )
            peripheralPosBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x01, 0x40, 0x50),
                maxWriteSizeForCentral = null,
            )
            peripheralPosBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x00, 0x60),
                maxWriteSizeForCentral = null,
            )
            delay(120.milliseconds)
            assertFalse(peripheralPosError.isCompleted)
            assertEquals(ByteString(0x40, 0x50, 0x60), peripheralPosManager.incomingMessages.receive())
            peripheralPosManager.close()

            // Peripheral negative test: stalled continuation chunk triggers idle timeout.
            val peripheralNegBridge = PairedBleHalBridge()
            val peripheralNegError = CompletableDeferred<Throwable>()
            val peripheralNegManager = BlePeripheralManagerImpl(
                hal = peripheralNegBridge.peripheralHal,
                partialMessageTimeout = 50.milliseconds,
            )
            peripheralNegManager.setCallbacks(onError = { peripheralNegError.complete(it) }, onClosed = {})
            peripheralNegManager.setUuids(stateUuid, c2sUuid, s2cUuid, null, null, false)
            peripheralNegBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
                maxWriteSizeForCentral = 512,
            )
            peripheralNegBridge.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x01, 0x40, 0x50),
                maxWriteSizeForCentral = null,
            )
            val peripheralTimeoutError = withTimeout(5.seconds) { peripheralNegError.await() }
            assertTrue(peripheralTimeoutError.message?.contains("Timed out") == true)
            peripheralNegManager.close()
        }
    }

    /**
     * In-memory [BleL2capChannel] backed by a pair of coroutine [Channel]s.
     *
     * To test stream reassembly in [readNOctets], [read] returns at most [maxBytesPerRead] bytes per
     * call even when a larger packet is waiting in [incoming], mimicking how real OS L2CAP streams
     * (`BluetoothSocket.inputStream` on Android or `NSInputStream` on iOS) can deliver arbitrary
     * partial chunks across multiple reads.
     */
    private class InMemoryBleL2capChannel(
        private val incoming: Channel<ByteString>,
        private val outgoing: Channel<ByteString>,
        private val maxBytesPerRead: Int = 17
    ) : BleL2capChannel {
        private var currentBuffer = ByteArray(0)
        private var currentOffset = 0

        override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            while (currentOffset >= currentBuffer.size) {
                val next = incoming.receiveCatching().getOrNull() ?: return -1
                currentBuffer = next.toByteArray()
                currentOffset = 0
            }
            val toCopy = min(min(length, currentBuffer.size - currentOffset), maxBytesPerRead)
            currentBuffer.copyInto(buffer, destinationOffset = offset, startIndex = currentOffset, endIndex = currentOffset + toCopy)
            currentOffset += toCopy
            return toCopy
        }

        override suspend fun write(data: ByteString) {
            outgoing.send(data)
        }

        override fun close() {
            incoming.close()
            outgoing.close()
        }
    }

    /**
     * Simulated in-memory Bluetooth radio link that connects a [BleCentralHal] ([centralHal]) and a
     * [BlePeripheralHal] ([peripheralHal]) directly to each other:
     * - When the peripheral starts advertising a service UUID, the central's scan for that UUID
     *   discovers it via [BleCentralHal.Callback.onPeripheralDiscovered].
     * - When the central requests an MTU, the bridge clamps it to [negotiatedMtu] and notifies both
     *   the peripheral and central callbacks.
     * - Central characteristic reads (`Ident`, `L2CAP`) are forwarded to the peripheral via
     *   [BlePeripheralHal.Callback.onCharacteristicReadRequest], and the peripheral's response in
     *   [BlePeripheralHal.sendReadResponse] is delivered back to the central via
     *   [BleCentralHal.Callback.onCharacteristicRead].
     * - Central characteristic writes (`State`, `Client2Server`) are forwarded to the peripheral via
     *   [BlePeripheralHal.Callback.onCharacteristicWriteRequest] and acknowledged via
     *   [BleCentralHal.Callback.onCharacteristicWrite].
     * - Peripheral characteristic notifications (`State`, `Server2Client`) are delivered to the
     *   central via [BleCentralHal.Callback.onCharacteristicChanged] and acknowledged via
     *   [BlePeripheralHal.Callback.onNotificationSent].
     * - When the central opens an L2CAP connection, two cross-wired [InMemoryBleL2capChannel]
     *   instances are created and delivered to [BlePeripheralHal.Callback.onL2capClientConnected]
     *   and [BleCentralHal.Callback.onL2capConnected].
     *
     * @param negotiatedMtu The maximum MTU supported by the simulated link.
     * @param publishedL2capPsm The PSM value assigned when the peripheral publishes an L2CAP channel.
     */
    private class PairedBleHalBridge(
        private val negotiatedMtu: Int = 515,
        private val publishedL2capPsm: Int = 128,
        private val omitIdentCharacteristic: Boolean = false,
        private val overrideIdentValue: ByteString? = null,
    ) {
        var advertisedServiceUuid: Uuid? = null
        val registeredCharacteristics = mutableSetOf<Uuid>()
        /** Raw GATT chunks written by the central to the `Client2Server` data characteristic. */
        val centralToPeripheralCharacteristicWrites = mutableListOf<ByteString>()
        /** Raw GATT chunks notified by the peripheral on the `Server2Client` data characteristic. */
        val peripheralToCentralNotifications = mutableListOf<ByteString>()
        var lastCentralL2capChannel: BleL2capChannel? = null
        var lastPeripheralL2capChannel: BleL2capChannel? = null
        var centralL2capClosedBeforeHalClose: Boolean? = null
        var peripheralL2capClosedBeforeHalClose: Boolean? = null
        var lastCentralTxChannel: Channel<ByteString>? = null
        var lastPeripheralTxChannel: Channel<ByteString>? = null
        var deferL2capTxUntilFlushed: Boolean = false
        var centralDeferredCloseCoordinator: DeferredCloseCoordinator? = null
        var peripheralDeferredCloseCoordinator: DeferredCloseCoordinator? = null
        private val pendingC2pChunks = ArrayDeque<ByteString>()
        private val pendingP2cChunks = ArrayDeque<ByteString>()
        private var deferredC2pChannel: Channel<ByteString>? = null
        private var deferredP2cChannel: Channel<ByteString>? = null

        fun flushDeferredL2capTx() {
            lastCentralTxChannel?.let { tx ->
                while (true) {
                    val chunk = tx.tryReceive().getOrNull() ?: break
                    pendingC2pChunks.addLast(chunk)
                }
            }
            lastPeripheralTxChannel?.let { tx ->
                while (true) {
                    val chunk = tx.tryReceive().getOrNull() ?: break
                    pendingP2cChunks.addLast(chunk)
                }
            }
            deferredC2pChannel?.let { peerRx ->
                if (!peerRx.isClosedForSend) {
                    while (pendingC2pChunks.isNotEmpty()) {
                        peerRx.trySend(pendingC2pChunks.removeFirst())
                    }
                }
            }
            deferredP2cChannel?.let { peerRx ->
                if (!peerRx.isClosedForSend) {
                    while (pendingP2cChunks.isNotEmpty()) {
                        peerRx.trySend(pendingP2cChunks.removeFirst())
                    }
                }
            }
        }
        private var nextReadRequestId = 1

        val centralHal = CentralSideHal()
        val peripheralHal = PeripheralSideHal()

        /** [BleCentralHal] endpoint of the [PairedBleHalBridge]. */
        inner class CentralSideHal : BleCentralHal {
            lateinit var halCallback: BleCentralHal.Callback
            override var isConnected: Boolean = false

            override fun setCallback(callback: BleCentralHal.Callback) {
                this.halCallback = callback
            }

            override fun waitForPowerOn() {
                halCallback.onPowerOn(null)
            }

            override fun startScan(serviceUuid: Uuid) {
                if (advertisedServiceUuid == serviceUuid) {
                    halCallback.onPeripheralDiscovered()
                }
            }

            override fun stopScan() {}
            override fun onScanStoppedAfterDiscovery() {}

            override fun connectToPeripheral() {
                isConnected = true
                halCallback.onConnected()
            }

            override fun requestMtu(mtu: Int) {
                val effectiveMtu = min(mtu, negotiatedMtu)
                if (effectiveMtu >= 22) {
                    peripheralHal.halCallback.onMtuChanged(effectiveMtu)
                }
                halCallback.onMtuChanged(effectiveMtu, null)
            }

            override fun discoverServices(serviceUuid: Uuid) {
                halCallback.onServicesDiscovered(hasTargetService = (advertisedServiceUuid == serviceUuid), error = null)
            }

            override fun discoverCharacteristics(
                stateCharacteristicUuid: Uuid,
                client2ServerCharacteristicUuid: Uuid,
                server2ClientCharacteristicUuid: Uuid,
                identCharacteristicUuid: Uuid?,
                l2capCharacteristicUuid: Uuid?
            ) {
                val hasL2cap = l2capCharacteristicUuid != null && registeredCharacteristics.contains(l2capCharacteristicUuid)
                val hasIdent = identCharacteristicUuid == null || registeredCharacteristics.contains(identCharacteristicUuid)
                halCallback.onCharacteristicsDiscovered(
                    maxWriteSize = null,
                    hasL2capCharacteristic = hasL2cap,
                    error = null,
                    hasIdentCharacteristic = hasIdent,
                )
            }

            override fun readCharacteristic(uuid: Uuid) {
                val reqId = nextReadRequestId++
                peripheralHal.pendingReadUuidByRequestId[reqId] = uuid
                peripheralHal.halCallback.onCharacteristicReadRequest(reqId, uuid)
            }

            override fun enableNotifications(characteristicUuid: Uuid) {
                halCallback.onDescriptorWrite(characteristicUuid, null)
            }

            override fun writeCharacteristic(uuid: Uuid, value: ByteString) {
                if (uuid != Uuid.parseHexDash("00000001-a123-48ce-896b-4c76973373e6") &&
                    uuid != Uuid.parseHexDash("00000005-a123-48ce-896b-4c76973373e6")
                ) {
                    centralToPeripheralCharacteristicWrites.add(value)
                }
                peripheralHal.halCallback.onCharacteristicWriteRequest(uuid, value, null)
                halCallback.onCharacteristicWrite(uuid, null)
            }

            override fun connectL2cap(psm: Int) {
                centralDeferredCloseCoordinator?.flushNow("PairedBleHalBridge new L2CAP connection")
                peripheralDeferredCloseCoordinator?.flushNow("PairedBleHalBridge new L2CAP connection")
                pendingC2pChunks.clear()
                pendingP2cChunks.clear()
                val c2p = Channel<ByteString>(Channel.UNLIMITED)
                val p2c = Channel<ByteString>(Channel.UNLIMITED)
                val centralOutgoing = if (deferL2capTxUntilFlushed) Channel<ByteString>(Channel.UNLIMITED) else c2p
                val peripheralOutgoing = if (deferL2capTxUntilFlushed) Channel<ByteString>(Channel.UNLIMITED) else p2c
                lastCentralTxChannel = centralOutgoing
                lastPeripheralTxChannel = peripheralOutgoing
                deferredC2pChannel = c2p
                deferredP2cChannel = p2c
                val centralChannel = InMemoryBleL2capChannel(incoming = p2c, outgoing = centralOutgoing)
                val peripheralChannel = InMemoryBleL2capChannel(incoming = c2p, outgoing = peripheralOutgoing)
                lastCentralL2capChannel = centralChannel
                lastPeripheralL2capChannel = peripheralChannel
                peripheralHal.halCallback.onL2capClientConnected(peripheralChannel)
                halCallback.onL2capConnected(centralChannel, null)
            }

            override fun closeConnectedL2capAttempt() {}
            override fun close() {
                centralL2capClosedBeforeHalClose = lastCentralTxChannel?.isClosedForSend
                isConnected = false
                val tx = lastCentralTxChannel
                if (deferL2capTxUntilFlushed && tx != null) {
                    while (true) {
                        val chunk = tx.tryReceive().getOrNull() ?: break
                        pendingC2pChunks.addLast(chunk)
                    }
                }
                val ch = lastCentralL2capChannel
                val peerRx = deferredC2pChannel
                lastCentralL2capChannel = null
                val closeAction = {
                    pendingC2pChunks.clear()
                    while (tx?.tryReceive()?.isSuccess == true) {}
                    ch?.close()
                    if (deferL2capTxUntilFlushed) {
                        peerRx?.close()
                    }
                    if (deferredC2pChannel === peerRx) {
                        deferredC2pChannel = null
                    }
                }
                val coordinator = centralDeferredCloseCoordinator
                if (coordinator != null && ch != null) {
                    coordinator.scheduleDeferredClose(closeAction)
                } else {
                    closeAction()
                }
            }
        }

        /** [BlePeripheralHal] endpoint of the [PairedBleHalBridge]. */
        inner class PeripheralSideHal : BlePeripheralHal {
            lateinit var halCallback: BlePeripheralHal.Callback
            val pendingReadUuidByRequestId = mutableMapOf<Int, Uuid>()
            var lastReadResponseStatusSuccess: Boolean? = null

            override fun setCallback(callback: BlePeripheralHal.Callback) {
                this.halCallback = callback
            }

            override fun waitForPowerOn() {
                halCallback.onPowerOn(null)
            }

            override fun publishL2capChannel() {
                halCallback.onL2capPublished(publishedL2capPsm, null)
            }

            override fun closeL2capServer() {}

            override fun setupGattServerAndAddService(
                serviceUuid: Uuid,
                stateCharacteristicUuid: Uuid,
                client2ServerCharacteristicUuid: Uuid,
                server2ClientCharacteristicUuid: Uuid,
                identCharacteristicUuid: Uuid?,
                l2capCharacteristicUuid: Uuid?,
                encodedL2capPsm: ByteString?
            ) {
                registeredCharacteristics.clear()
                registeredCharacteristics.add(stateCharacteristicUuid)
                registeredCharacteristics.add(client2ServerCharacteristicUuid)
                registeredCharacteristics.add(server2ClientCharacteristicUuid)
                if (identCharacteristicUuid != null && !omitIdentCharacteristic) {
                    registeredCharacteristics.add(identCharacteristicUuid)
                }
                if (l2capCharacteristicUuid != null) {
                    registeredCharacteristics.add(l2capCharacteristicUuid)
                }
                halCallback.onServiceAdded(null)
            }

            override fun startAdvertising(serviceUuid: Uuid) {
                advertisedServiceUuid = serviceUuid
                halCallback.onAdvertisingStarted(null)
            }

            override fun stopAdvertising() {
                advertisedServiceUuid = null
            }

            override fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteString) {
                lastReadResponseStatusSuccess = statusSuccess
                val uuid = pendingReadUuidByRequestId.remove(requestId) ?: return
                if (statusSuccess) {
                    val effectiveValue = if (
                        overrideIdentValue != null &&
                        uuid == Uuid.parseHexDash("00000008-a123-48ce-896b-4c76973373e6")
                    ) {
                        overrideIdentValue
                    } else {
                        value
                    }
                    centralHal.halCallback.onCharacteristicRead(uuid, effectiveValue, null)
                } else {
                    centralHal.halCallback.onCharacteristicRead(uuid, null, IllegalStateException("GATT read failed"))
                }
            }

            override fun notifyCharacteristicChanged(uuid: Uuid, value: ByteString) {
                if (uuid != Uuid.parseHexDash("00000001-a123-48ce-896b-4c76973373e6") &&
                    uuid != Uuid.parseHexDash("00000005-a123-48ce-896b-4c76973373e6")
                ) {
                    peripheralToCentralNotifications.add(value)
                }
                centralHal.halCallback.onCharacteristicChanged(uuid, value)
                halCallback.onNotificationSent(uuid, null)
            }

            override fun close() {
                peripheralL2capClosedBeforeHalClose = lastPeripheralTxChannel?.isClosedForSend
                advertisedServiceUuid = null
                val tx = lastPeripheralTxChannel
                if (deferL2capTxUntilFlushed && tx != null) {
                    while (true) {
                        val chunk = tx.tryReceive().getOrNull() ?: break
                        pendingP2cChunks.addLast(chunk)
                    }
                }
                val ch = lastPeripheralL2capChannel
                val peerRx = deferredP2cChannel
                lastPeripheralL2capChannel = null
                val closeAction = {
                    pendingP2cChunks.clear()
                    while (tx?.tryReceive()?.isSuccess == true) {}
                    ch?.close()
                    if (deferL2capTxUntilFlushed) {
                        peerRx?.close()
                    }
                    if (deferredP2cChannel === peerRx) {
                        deferredP2cChannel = null
                    }
                }
                val coordinator = peripheralDeferredCloseCoordinator
                if (coordinator != null && ch != null) {
                    coordinator.scheduleDeferredClose(closeAction)
                } else {
                    closeAction()
                }
            }
        }
    }

    private suspend fun CoroutineScope.openDirectL2capPair(
        bridge: PairedBleHalBridge,
    ): Pair<BleTransportPeripheralMdoc, BleTransportPeripheralMdocReader> {
        val centralManager = BleCentralManagerImpl(
            hal = bridge.centralHal,
            postScanDelay = Duration.ZERO,
        )
        val peripheralManager = BlePeripheralManagerImpl(hal = bridge.peripheralHal)
        val mdoc = BleTransportPeripheralMdoc(
            role = MdocRole.MDOC,
            options = MdocTransportOptions(),
            peripheralManager = peripheralManager,
            uuid = serviceUuid,
            gattEnabled = false,
            directL2capEnabled = true,
        )
        mdoc.advertise()
        val reader = BleTransportPeripheralMdocReader(
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(),
            centralManager = centralManager,
            uuid = serviceUuid,
            psm = peripheralManager.l2capPsm,
        )
        val mdocOpenJob = async(start = CoroutineStart.UNDISPATCHED) { mdoc.open(eDeviceKey) }
        val readerOpenJob = async { reader.open(eDeviceKey) }
        mdocOpenJob.await()
        readerOpenJob.await()
        return mdoc to reader
    }

    /**
     * Verifies [DeferredCloseCoordinator] lifecycle guarantees for delayed BLE/L2CAP teardown:
     * - Calling [DeferredCloseCoordinator.flushNow] when nothing is pending is a safe no-op.
     * - Calling [DeferredCloseCoordinator.scheduleDeferredClose] defers execution until
     *   `delayDuration` elapses rather than closing synchronously.
     * - Calling [DeferredCloseCoordinator.flushNow] before the timer fires runs the pending close
     *   synchronously once and cancels the timer so it never runs a second time.
     * - Scheduling a second close while one is pending flushes the previous resource first so at
     *   most one deferred close remains open at any time.
     */
    @Test
    fun deferredCloseCoordinatorDefersFlushesAndReplacesCleanly() = runTest {
        val coordinator = DeferredCloseCoordinator(
            tag = "TestDeferredClose",
            delayDuration = 500.milliseconds,
            scope = backgroundScope,
        )
        coordinator.flushNow("idle")

        var firstClosed = 0
        coordinator.scheduleDeferredClose { firstClosed++ }
        runCurrent()
        assertEquals(0, firstClosed)
        delay(500.milliseconds)
        runCurrent()
        assertEquals(1, firstClosed)

        var secondClosed = 0
        coordinator.scheduleDeferredClose { secondClosed++ }
        runCurrent()
        coordinator.flushNow("new connection")
        assertEquals(1, secondClosed)
        delay(600.milliseconds)
        runCurrent()
        assertEquals(1, secondClosed)

        var thirdClosed = 0
        var fourthClosed = 0
        coordinator.scheduleDeferredClose { thirdClosed++ }
        runCurrent()
        coordinator.scheduleDeferredClose { fourthClosed++ }
        assertEquals(1, thirdClosed)
        assertEquals(0, fourthClosed)
        delay(600.milliseconds)
        runCurrent()
        assertEquals(1, fourthClosed)
    }

    /**
     * Verifies that closing an L2CAP transport delegates L2CAP channel closure to the HAL:
     * - Closing [BleTransportPeripheralMdocReader] leaves the central L2CAP channel open until
     *   [BleCentralHal.close] runs rather than closing it prematurely in
     *   [BleCentralManagerImpl.close].
     * - Closing [BleTransportPeripheralMdoc] leaves the peripheral L2CAP channel open until
     *   [BlePeripheralHal.close] runs rather than closing it prematurely in
     *   [BlePeripheralManagerImpl.close].
     */
    @Test
    fun managerCloseDelegatesL2capChannelCloseToHal() = runTest {
        val bridge1 = PairedBleHalBridge()
        val (mdoc1, reader1) = openDirectL2capPair(bridge1)
        reader1.close()
        assertEquals(false, bridge1.centralL2capClosedBeforeHalClose)
        assertEquals(true, bridge1.lastCentralTxChannel?.isClosedForSend)
        mdoc1.close()

        val bridge2 = PairedBleHalBridge()
        val (mdoc2, reader2) = openDirectL2capPair(bridge2)
        mdoc2.close()
        assertEquals(false, bridge2.peripheralL2capClosedBeforeHalClose)
        assertEquals(true, bridge2.lastPeripheralTxChannel?.isClosedForSend)
        reader2.close()
    }

    /**
     * Verifies that deferred L2CAP close preserves in-flight session-termination frames across
     * reader- or holder-initiated disconnects:
     * - Uses [PairedBleHalBridge] with `deferL2capTxUntilFlushed = true` so written L2CAP chunks
     *   remain queued in TX until explicitly flushed (modeling kernel/Controller TX buffers).
     * - Central deferred close: reader sends termination, closes immediately, and the HAL keeps the
     *   underlying channel open for 2 seconds so flushing TX delivers the frame to the mdoc before
     *   virtual time advances and closes the channel.
     * - Peripheral deferred close: mdoc sends termination, closes immediately, and the HAL keeps
     *   the underlying channel open for 2 seconds so flushing TX delivers the frame to the reader
     *   before teardown.
     * - Immediate-close negative control: without [DeferredCloseCoordinator], closing immediately
     *   drops unflushed TX bytes and causes the peer's `waitForMessage()` to fail with
     *   [MdocTransportException].
     */
    @Test
    fun deferredL2capCloseAllowsInFlightTerminationMessageToDrain() = runTest {
        val terminationBytes = ByteString(0xA1.toByte(), 0x18, 0x18, 0x01, 0x02, 0x03)

        // Central (reader) closes while termination frame is still buffered in TX: deferred HAL
        // close keeps socket open.
        run {
            val scheduler = TestCoroutineScheduler()
            val coordinatorJob = SupervisorJob()
            val coordinator = DeferredCloseCoordinator(
                tag = "TestCentralDeferred",
                delayDuration = 2.seconds,
                scope = CoroutineScope(
                    StandardTestDispatcher(scheduler) + coordinatorJob
                ),
            )
            val bridge = PairedBleHalBridge().apply {
                deferL2capTxUntilFlushed = true
                centralDeferredCloseCoordinator = coordinator
            }
            val (mdoc, reader) = openDirectL2capPair(bridge)
            try {
                val centralTx = bridge.lastCentralTxChannel!!
                reader.sendMessage(terminationBytes)
                reader.close()
                scheduler.runCurrent()
                assertEquals(false, centralTx.isClosedForSend)

                bridge.flushDeferredL2capTx()
                val received = withContext(Dispatchers.Default) {
                    withTimeout(5.seconds) { mdoc.waitForMessage() }
                }
                assertEquals(terminationBytes, received)
                assertEquals(false, centralTx.isClosedForSend)

                scheduler.advanceTimeBy(2.seconds)
                scheduler.runCurrent()
                assertEquals(true, centralTx.isClosedForSend)
                mdoc.close()
            } finally {
                coordinatorJob.cancel()
            }
        }

        // Peripheral closes while termination frame is still buffered in TX: deferred HAL close keeps socket open.
        run {
            val scheduler = TestCoroutineScheduler()
            val coordinatorJob = SupervisorJob()
            val coordinator = DeferredCloseCoordinator(
                tag = "TestPeripheralDeferred",
                delayDuration = 2.seconds,
                scope = CoroutineScope(
                    StandardTestDispatcher(scheduler) + coordinatorJob
                ),
            )
            val bridge = PairedBleHalBridge().apply {
                deferL2capTxUntilFlushed = true
                peripheralDeferredCloseCoordinator = coordinator
            }
            val (mdoc, reader) = openDirectL2capPair(bridge)
            try {
                val peripheralTx = bridge.lastPeripheralTxChannel!!
                mdoc.sendMessage(terminationBytes)
                mdoc.close()
                scheduler.runCurrent()
                assertEquals(false, peripheralTx.isClosedForSend)

                bridge.flushDeferredL2capTx()
                val received = withContext(Dispatchers.Default) {
                    withTimeout(5.seconds) { reader.waitForMessage() }
                }
                assertEquals(terminationBytes, received)
                assertEquals(false, peripheralTx.isClosedForSend)

                scheduler.advanceTimeBy(2.seconds)
                scheduler.runCurrent()
                assertEquals(true, peripheralTx.isClosedForSend)
                reader.close()
            } finally {
                coordinatorJob.cancel()
            }
        }

        // Negative control: without deferred close, immediate teardown drops unflushed TX bytes.
        run {
            val bridge = PairedBleHalBridge().apply {
                deferL2capTxUntilFlushed = true
            }
            val (mdoc, reader) = openDirectL2capPair(bridge)
            val centralTx = bridge.lastCentralTxChannel!!
            reader.sendMessage(terminationBytes)
            reader.close()
            assertEquals(true, centralTx.isClosedForSend)

            bridge.flushDeferredL2capTx()
            assertFailsWith<MdocTransportException> {
                withContext(Dispatchers.Default) {
                    withTimeout(5.seconds) { mdoc.waitForMessage() }
                }
            }
            mdoc.close()
        }
    }

    @Test
    fun peripheralIgnoresPreStartAndPostL2capGattWrites() = runTest {
        withContext(Dispatchers.Default) {
            val stateUuid = Uuid.fromULongs(1UL, 1UL)
            val c2sUuid = Uuid.fromULongs(1UL, 2UL)
            val s2cUuid = Uuid.fromULongs(1UL, 3UL)
            val identUuid = Uuid.fromULongs(1UL, 4UL)

            // Case 1: Pre-Start writes (State=0x02, State=0x7F, valid and malformed Client2Server) are ignored.
            val bridge1 = PairedBleHalBridge()
            var error1: Throwable? = null
            val manager1 = BlePeripheralManagerImpl(hal = bridge1.peripheralHal)
            manager1.setCallbacks(onError = { error1 = it }, onClosed = {})
            manager1.setUuids(stateUuid, c2sUuid, s2cUuid, identUuid, null, false)

            bridge1.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_END.toByte()),
                maxWriteSizeForCentral = null,
            )
            bridge1.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(0x7F),
                maxWriteSizeForCentral = null,
            )
            bridge1.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x00, 0x01),
                maxWriteSizeForCentral = null,
            )
            bridge1.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x09, 0x01),
                maxWriteSizeForCentral = null,
            )

            assertNull(error1)
            assertNull(withTimeoutOrNull(20.milliseconds) { manager1.incomingMessages.receive() })
            assertEquals(4, manager1.warnings.count { it.code == TransportWarningCode.BLE_UNEXPECTED_CALLBACK })

            // Positive control: after State=0x01, Client2Server message is accepted normally.
            bridge1.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
                maxWriteSizeForCentral = null,
            )
            bridge1.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x00, 0x42),
                maxWriteSizeForCentral = null,
            )
            assertEquals(ByteString(0x42), withTimeout(5.seconds) { manager1.incomingMessages.receive() })
            assertNull(error1)
            manager1.close()

            // Case 2: Once an L2CAP channel is connected, GATT writes and reads are rejected.
            val bridge2 = PairedBleHalBridge()
            var error2: Throwable? = null
            val manager2 = BlePeripheralManagerImpl(hal = bridge2.peripheralHal)
            manager2.setCallbacks(onError = { error2 = it }, onClosed = {})
            manager2.setUuids(stateUuid, c2sUuid, s2cUuid, identUuid, null, true)
            manager2.setESenderKeyBytes(eDeviceKey)

            val c2p = Channel<ByteString>(Channel.UNLIMITED)
            val p2c = Channel<ByteString>(Channel.UNLIMITED)
            val peripheralChannel = InMemoryBleL2capChannel(incoming = c2p, outgoing = p2c)
            bridge2.peripheralHal.halCallback.onL2capClientConnected(peripheralChannel)
            assertTrue(manager2.usingL2cap)

            bridge2.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte()),
                maxWriteSizeForCentral = null,
            )
            bridge2.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = stateUuid,
                value = ByteString(BleTransportConstants.STATE_CHARACTERISTIC_END.toByte()),
                maxWriteSizeForCentral = null,
            )
            bridge2.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x00, 0x11),
                maxWriteSizeForCentral = null,
            )
            bridge2.peripheralHal.halCallback.onCharacteristicWriteRequest(
                uuid = c2sUuid,
                value = ByteString(0x09, 0x11),
                maxWriteSizeForCentral = null,
            )
            bridge2.peripheralHal.lastReadResponseStatusSuccess = null
            bridge2.peripheralHal.halCallback.onCharacteristicReadRequest(requestId = 1, uuid = identUuid)

            assertNull(error2)
            assertEquals(false, bridge2.peripheralHal.lastReadResponseStatusSuccess)
            assertNull(withTimeoutOrNull(20.milliseconds) { manager2.incomingMessages.receive() })
            assertEquals(4, manager2.warnings.count { it.code == TransportWarningCode.BLE_UNEXPECTED_CALLBACK })

            // Positive control: L2CAP messages still deliver normally.
            val l2capPayload = ByteString(0x55, 0x66, 0x77)
            val frame = buildByteString {
                appendUInt32(l2capPayload.size.toUInt())
                append(l2capPayload)
            }
            c2p.send(frame)
            assertEquals(l2capPayload, withTimeout(5.seconds) { manager2.incomingMessages.receive() })
            assertNull(error2)

            peripheralChannel.close()
            manager2.close()
        }
    }
}
