package org.multipaz.mdoc.nfc

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.channels.SendChannel
import kotlinx.coroutines.channels.consumeEach
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPrivateKeyDoubleCoordinate
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportException
import org.multipaz.mdoc.transport.NfcCceTransportMdoc
import org.multipaz.mdoc.transport.NfcCceTransportMdocReader
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcCommandFailedException
import org.multipaz.nfc.NfcIsoTag
import org.multipaz.nfc.NfcTagLostException
import org.multipaz.nfc.ResponseApdu
import org.multipaz.util.Constants
import org.multipaz.util.UUID
import org.multipaz.util.fromHex
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

private const val TAG = "MdocNfcCceEngagementHelperTest"

/**
 * Unit tests for [MdocNfcCceEngagementHelper] (wallet-side NFC CCE engagement and data transfer) and
 * [mdocReaderNfcHandover] / [NfcCceTransportMdocReader] / [NfcCceTransportMdoc] according to
 * ISO/IEC 18013-5 Second Edition Clause 9.5 (AID `A0000002480401`).
 *
 * ### How ISO 18013-5 Second Edition NFC CCE Engagement works
 * Unlike the 2021 NDEF engagement (which uses Type 4 Tag `READ BINARY` / `UPDATE BINARY` commands
 * on AID `D2760000850101` followed by a separate `SELECT APPLICATION` for NFC data transfer on AID
 * `A0000002480400`), NFC CCE uses a single application (`A0000002480401`) for both engagement and
 * data transfer:
 * 1. **Application selection (`SELECT APPLICATION`)**:
 *    - The reader selects `A0000002480401`.
 *    - [MdocNfcCceEngagementHelper] responds with `9000` and a CBOR `CCESelectResponse` map
 *      `{0: apduCommandMaxSize, 1: apduResponseMaxSize}`.
 * 2. **Handover exchange (`INS_ENVELOPE` #1)**:
 *    - The reader sends a CBOR `CCEHandoverRequest` `{0: ReaderEngagement}` encapsulated
 *      in BER-TLV `DO'53'`, containing `EReaderKey` and any offered secondary connection methods.
 *    - [MdocNfcCceEngagementHelper] invokes `handoverPicker` to select at most one secondary
 *      connection method (or `null` for NFC-only), builds `DeviceEngagement` (omitting
 *      `DeviceRetrievalMethods` for NFC-only), invokes `onHandoverComplete`, and returns the CBOR
 *      `CCEHandoverSelect` `{0: DeviceEngagement}` in `DO'53'`.
 *    - If the mdoc omitted the BLE UUID in `DeviceEngagement` (because the UUID was supplied by the
 *      reader in `CCEHandoverRequest`), [mdocReaderNfcHandover] supplements the reader's BLE UUID back
 *      onto the returned [MdocConnectionMethod.Ble].
 * 3. **Concurrent / NFC-only data transfer (`INS_ENVELOPE` #2+)**:
 *    - Subsequent `ENVELOPE` APDUs on the same selected application carry encrypted session messages
 *      (`DeviceRequest` / `DeviceResponse` / session termination) between
 *      [NfcCceTransportMdocReader] and [NfcCceTransportMdoc] (via
 *      [MdocNfcCceEngagementHelper.onMessageReceived] and [MdocNfcCceEngagementHelper.sendMessage]),
 *      running in parallel with any negotiated secondary BLE transport.
 *
 * ### Test doubles used in this file
 * - [LoopbackIsoTag]: In-memory [NfcIsoTag] that forwards [CommandApdu] calls to
 *   [MdocNfcCceEngagementHelper.processApdu], records a full APDU transcript, tracks `close()` calls
 *   (`closeCount` and `closedDeferred`), and supports simulating mid-transaction tag loss via
 *   `failNextTransceive`.
 * - [LoopbackTransport]: Pair of in-memory [Channel]-connected [MdocTransport] instances used to
 *   simulate the negotiated secondary BLE transport between [NfcCceTransportMdocReader] and
 *   [NfcCceTransportMdoc].
 */
class MdocNfcCceEngagementHelperTest {

    /**
     * In-memory [NfcIsoTag] that routes [transceive] calls to [MdocNfcCceEngagementHelper.processApdu],
     * records the APDU transcript, and tracks `close()` invocations.
     */
    class LoopbackIsoTag(
        val engagementHelper: MdocNfcCceEngagementHelper,
        override val maxTransceiveLength: Int = 65536,
    ): NfcIsoTag() {
        val transcript = StringBuilder()
        val commands = mutableListOf<CommandApdu>()
        var failNextTransceive = false
        var closeCount = 0
        val closedDeferred = CompletableDeferred<Unit>()

        override suspend fun close() {
            closeCount++
            transcript.appendLine("close")
            closedDeferred.complete(Unit)
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            if (failNextTransceive) {
                throw NfcTagLostException("Tag was lost during transceive")
            }
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            commands.add(command)
            transcript.appendLine("$command")
            val response = engagementHelper.processApdu(command)
            val encodedResponse = response.encode()
            check(encodedResponse.size <= maxTransceiveLength) {
                "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            transcript.appendLine("$response")
            return response
        }
    }

    private suspend fun getEDeviceKey(): EcPrivateKey {
        return EcPrivateKeyDoubleCoordinate(
            curve = EcCurve.P256,
            x = ByteString("711b420f708e686917b799e5991346c318a6bd89ac32d04e78cb537cd89dcaa9".fromHex()),
            y = ByteString("1b99557fca9a63617246669eababc7a36068db058e9c98b067a5eba3233b451c".fromHex()),
            d = "18c78253d73ceb03088a1b3a9a14317aef2af89ea0d6a435eaac3fc19d5fe02d".fromHex()
        )
    }

    private suspend fun getEReaderKey(): EcPrivateKey {
        return EcPrivateKeyDoubleCoordinate(
            curve = EcCurve.P256,
            x = ByteString("db1b6d2cc5e6baebd12fb76d4fa40957659832e41cade15db9038f37ef5ba321".fromHex()),
            y = ByteString("b0361e208471bb94a687089c4957fc4d9983abe04cdeeb155bcd690640137727".fromHex()),
            d = "4e1238f4f265bf02e63af384690940ddf67a9d19577119a48e78fcc4a3fed971".fromHex()
        )
    }

    /**
     * Verifies end-to-end NFC CCE engagement and data transfer in NFC-only mode, including:
     * - Handover negotiation over `A0000002480401` with `CCESelectResponse` and `CCEHandover`.
     * - Request, response, and session termination message exchange between
     *   [NfcCceTransportMdocReader] and [NfcCceTransportMdoc].
     * - Deferred tag closing (500ms grace period) when `close()` is called immediately after sending
     *   the session termination message, and idempotency when `close()` is called multiple times.
     */
    @Test
    fun testNfcOnly() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()

        lateinit var mdocReaderTransport: NfcCceTransportMdocReader
        lateinit var mdocTransport: NfcCceTransportMdoc

        var handoverComplete = false
        var receivedHandover: DataItem? = null
        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { connectionMethod, encodedDeviceEngagement, handover, receivedEReaderKey ->
                assertNull(connectionMethod)
                assertEquals(eReaderKey.publicKey, receivedEReaderKey)
                receivedHandover = handover
                handoverComplete = true
            },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { connectionMethods ->
                assertTrue(connectionMethods.isEmpty())
                null
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = emptyList(),
            options = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey)
        )
        assertNotNull(handoverResult)
        assertTrue(handoverResult.connectionMethods.isEmpty())
        assertEquals(MdocHandoverType.CCE_HANDOVER, handoverResult.type)
        assertEquals(eReaderKey, handoverResult.eReaderKey)
        assertEquals(65535, handoverResult.apduCommandMaxSize)
        assertEquals(65536, handoverResult.apduResponseMaxSize)
        assertEquals(receivedHandover, handoverResult.handover)

        assertTrue(handoverComplete)

        mdocReaderTransport = NfcCceTransportMdocReader(
            nfcTag = tag,
            negotiatedTransport = null,
            apduCommandMaxSize = handoverResult.apduCommandMaxSize,
            apduResponseMaxSize = handoverResult.apduResponseMaxSize,
        )
        mdocReaderTransport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)

        mdocTransport = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                engagementHelper.sendMessage(message)
                true
            }
        )
        mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)

        val request = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3)))
        }).toByteArray()
        mdocReaderTransport.sendMessage(request)
        assertContentEquals(request, mdocTransport.waitForMessage())

        val response = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3, 4)))
        }).toByteArray()
        mdocTransport.sendMessage(response)
        assertContentEquals(response, mdocReaderTransport.waitForMessage())

        val sessionTermination = Cbor.encode(buildCborMap {
            put("status", Constants.SESSION_DATA_STATUS_SESSION_TERMINATION)
        }).toByteArray()

        mdocReaderTransport.sendMessage(sessionTermination)
        // Calling close() twice immediately after sending session termination (as reader flows do via try/finally)
        // must not close the tag prematurely before the 500ms grace period delivers the termination APDU.
        mdocReaderTransport.close()
        mdocReaderTransport.close()
        assertEquals(0, tag.closeCount)
        assertContentEquals(sessionTermination, mdocTransport.waitForMessage())
        withContext(Dispatchers.Default) {
            withTimeout(5.seconds) {
                tag.closedDeferred.await()
            }
        }
        assertEquals(1, tag.closeCount)
        mdocTransport.close()

        assertEquals(
            """
                CommandApdu(cla=0, ins=164, p1=4, p2=0, payload=ByteString(size=7 hex=a0000002480401), le=256)
                ResponseApdu(status=36864, payload=ByteString(size=11 hex=a20019ffff011a00010000))
                CommandApdu(cla=0, ins=195, p1=0, p2=0, payload=ByteString(size=92 hex=535aa100a20063312e31018201d818584ba401022001215820db1b6d2cc5e6baebd12fb76d4fa40957659832e41cade15db9038f37ef5ba321225820b0361e208471bb94a687089c4957fc4d9983abe04cdeeb155bcd690640137727), le=65527)
                ResponseApdu(status=36864, payload=ByteString(size=100 hex=5362a100a40063312e31018201d818584ba401022001215820711b420f708e686917b799e5991346c318a6bd89ac32d04e78cb537cd89dcaa92258201b99557fca9a63617246669eababc7a36068db058e9c98b067a5eba3233b451c058006a203f504f5))
                CommandApdu(cla=0, ins=195, p1=0, p2=0, payload=ByteString(size=12 hex=530aa1646461746143010203), le=65527)
                ResponseApdu(status=36864, payload=ByteString(size=13 hex=530ba164646174614401020304))
                CommandApdu(cla=0, ins=195, p1=0, p2=0, payload=ByteString(size=11 hex=5309a16673746174757314), le=65527)
                close
            """.trimIndent().trim(),
            tag.transcript.toString().trim()
        )
    }

    /**
     * In-memory [MdocTransport] backed by a pair of [Channel]s to simulate a secondary BLE transport
     * alongside NFC CCE.
     */
    class LoopbackTransport(
        override val role: MdocRole,
        override val connectionMethod: MdocConnectionMethod,
        val incomingMessages: Channel<ByteString>,
        val outgoingMessages: Channel<ByteString>
    ): MdocTransport() {

        val mutableState = MutableStateFlow<State>(State.IDLE)

        override val state = mutableState.asStateFlow()

        override val scanningTime: Duration?
            get() = null

        override suspend fun advertise() {}

        private var closed = false

        override suspend fun close() {
            closed = true
        }

        override suspend fun open(eSenderKeyBytes: ByteString) {
            mutableState.value = State.CONNECTED
        }

        override suspend fun sendMessage(message: ByteArray) {
            outgoingMessages.send(ByteString(message))
        }

        override suspend fun waitForMessage(): ByteArray {
            return incomingMessages.receive().toByteArray()
        }
    }

    /**
     * Verifies NFC CCE handover where the reader offers BLE Direct L2CAP Central Mode, the mdoc selects
     * the BLE method, and both [NfcCceTransportMdocReader] and [NfcCceTransportMdoc] exchange
     * messages with the secondary BLE [LoopbackTransport] attached.
     */
    @Test
    fun testWithBle() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()

        lateinit var mdocReaderTransport: NfcCceTransportMdocReader
        lateinit var mdocTransport: NfcCceTransportMdoc

        val methods = listOf(
            MdocConnectionMethod.Ble.DirectL2capCentral(
                uuid = UUID(1UL, 2UL),
                psm = 192,
            )
        )

        var handoverComplete = false
        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { connectionMethod, encodedDeviceEngagement, handover, receivedEReaderKey ->
                assertEquals(methods.first(), connectionMethod)
                assertEquals(eReaderKey.publicKey, receivedEReaderKey)
                handoverComplete = true
            },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { connectionMethods ->
                assertEquals(1, connectionMethods.size)
                assertEquals(methods.first(), connectionMethods[0])
                // Pick the BLE method
                connectionMethods[0]
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = methods,
            options = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey)
        )
        assertNotNull(handoverResult)
        assertEquals(MdocHandoverType.CCE_HANDOVER, handoverResult.type)
        assertEquals(1, handoverResult.connectionMethods.size)
        assertEquals(methods.first(), handoverResult.connectionMethods[0])

        assertTrue(handoverComplete)

        val mdocToReader = Channel<ByteString>(Channel.UNLIMITED)
        val readerToMdoc = Channel<ByteString>(Channel.UNLIMITED)

        val bleMdocReaderTransport = LoopbackTransport(
            role = MdocRole.MDOC_READER,
            connectionMethod = methods[0],
            incomingMessages = mdocToReader,
            outgoingMessages = readerToMdoc
        )

        val bleMdocTransport = LoopbackTransport(
            role = MdocRole.MDOC,
            connectionMethod = methods[0],
            incomingMessages = readerToMdoc,
            outgoingMessages = mdocToReader
        )

        mdocReaderTransport = NfcCceTransportMdocReader(
            nfcTag = tag,
            negotiatedTransport = bleMdocReaderTransport
        )
        mdocReaderTransport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)

        mdocTransport = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                engagementHelper.sendMessage(message)
                true
            }
        )
        mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)
        mdocTransport.setTransport(bleMdocTransport)

        val request = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3)))
        }).toByteArray()
        mdocReaderTransport.sendMessage(request)
        assertContentEquals(request, mdocTransport.waitForMessage())

        val response = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3, 4)))
        }).toByteArray()
        mdocTransport.sendMessage(response)
        assertContentEquals(response, mdocReaderTransport.waitForMessage())

        val sessionTermination = Cbor.encode(buildCborMap {
            put("status", Constants.SESSION_DATA_STATUS_SESSION_TERMINATION)
        }).toByteArray()

        mdocReaderTransport.sendMessage(sessionTermination)
        assertContentEquals(sessionTermination, mdocTransport.waitForMessage())

        mdocTransport.sendMessage(sessionTermination)
        assertContentEquals(sessionTermination, mdocReaderTransport.waitForMessage())
    }

    /**
     * Verifies that when the mdoc selects BLE Central Mode during NFC CCE handover, `centralModeUuid`
     * and `directL2capPsm` are omitted from `CCEHandoverSelect` on the wire (per ISO 18013-5 Second
     * Edition Clause 11.1.2, since the reader already provided them in `CCEHandoverRequest`), and
     * [mdocReaderNfcHandover] supplements them back onto the returned [MdocConnectionMethod.Ble] while
     * preserving the raw `encodedDeviceEngagement` bytes for `SessionTranscript`.
     */
    @Test
    fun testWithBleOmitUuidCentralClientMode() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()

        val bleUuid = UUID(10UL, 20UL)
        val readerMethods = listOf(
            MdocConnectionMethod.Ble.DirectL2capCentral(
                uuid = bleUuid,
                psm = 192,
            ),
            MdocConnectionMethod.Ble.GattCentral(
                uuid = bleUuid,
            ),
        )

        // The mdoc selects DirectL2capCentral without UUID in DeviceEngagement
        val mdocBleMethodWithoutUuid = MdocConnectionMethod.Ble.DirectL2capCentral()

        lateinit var mdocReaderTransport: NfcCceTransportMdocReader
        lateinit var mdocTransport: NfcCceTransportMdoc

        var handoverComplete = false
        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { connectionMethod, encodedDeviceEngagement, handover, receivedEReaderKey ->
                handoverComplete = true
            },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { connectionMethods ->
                assertEquals(2, connectionMethods.size)
                assertTrue(connectionMethods[0] is MdocConnectionMethod.Ble.DirectL2capCentral)
                assertTrue(connectionMethods[1] is MdocConnectionMethod.Ble.GattCentral)
                // Pick DirectL2capCentral without UUID
                mdocBleMethodWithoutUuid
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = readerMethods,
            options = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey)
        )
        assertNotNull(handoverResult)
        assertEquals(MdocHandoverType.CCE_HANDOVER, handoverResult.type)
        assertEquals(1, handoverResult.connectionMethods.size)

        // Verify that the reader supplemented uuid and psm from readerMethods
        val supplementedMethod = handoverResult.connectionMethods[0] as MdocConnectionMethod.Ble.DirectL2capCentral
        assertEquals(bleUuid, supplementedMethod.uuid)
        assertEquals(192, supplementedMethod.psm)

        // Verify that raw DeviceEngagement received from the mdoc had no UUID and no PSM
        val deFromMdoc = DeviceEngagement.fromDataItem(
            Cbor.decode(handoverResult.encodedDeviceEngagement)
        )
        assertEquals(1, deFromMdoc.connectionMethods.size)
        val deBleMethod = deFromMdoc.connectionMethods[0] as MdocConnectionMethod.Ble.DirectL2capCentral
        assertNull(deBleMethod.uuid)
        assertNull(deBleMethod.psm)

        assertTrue(handoverComplete)

        val mdocToReader = Channel<ByteString>(Channel.UNLIMITED)
        val readerToMdoc = Channel<ByteString>(Channel.UNLIMITED)

        val bleMdocReaderTransport = LoopbackTransport(
            role = MdocRole.MDOC_READER,
            connectionMethod = supplementedMethod,
            incomingMessages = mdocToReader,
            outgoingMessages = readerToMdoc
        )

        val bleMdocTransport = LoopbackTransport(
            role = MdocRole.MDOC,
            connectionMethod = supplementedMethod,
            incomingMessages = readerToMdoc,
            outgoingMessages = mdocToReader
        )

        mdocReaderTransport = NfcCceTransportMdocReader(
            nfcTag = tag,
            negotiatedTransport = bleMdocReaderTransport
        )
        mdocReaderTransport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)

        mdocTransport = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                engagementHelper.sendMessage(message)
                true
            }
        )
        mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)
        mdocTransport.setTransport(bleMdocTransport)

        val request = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(10, 20, 30)))
        }).toByteArray()
        mdocReaderTransport.sendMessage(request)
        assertContentEquals(request, mdocTransport.waitForMessage())

        val response = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(10, 20, 30, 40)))
        }).toByteArray()
        mdocTransport.sendMessage(response)
        assertContentEquals(response, mdocReaderTransport.waitForMessage())
    }

    /**
     * Verifies ISO/IEC 18013-5 Second Edition Clause 11.1.2 for BLE Peripheral Server Mode in CCE:
     * 1. The reader omits `peripheralModeUuid` (key `10`) in `CCEHandoverRequest`.
     * 2. When the mdoc selects `gattPeripheral` without pre-populating `peripheralModeUuid`,
     *    [MdocNfcCceEngagementHelper] automatically generates a fresh `peripheralModeUuid` for
     *    `CCEHandoverSelect` and passes it to both `onHandoverComplete` and the reader.
     */
    @Test
    fun testWithBlePeripheralServerModeAutoGeneratesUuid() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()

        val readerMethods = listOf(
            MdocConnectionMethod.Ble.GattPeripheral()
        )

        lateinit var mdocReaderTransport: NfcCceTransportMdocReader
        lateinit var mdocTransport: NfcCceTransportMdoc

        var mdocObservedUuid: UUID? = null
        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { connectionMethod, _, _, _ ->
                val ble = connectionMethod as MdocConnectionMethod.Ble.GattPeripheral
                assertNotNull(ble.uuid)
                mdocObservedUuid = ble.uuid
            },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { connectionMethods ->
                assertEquals(1, connectionMethods.size)
                val offered = connectionMethods[0] as MdocConnectionMethod.Ble.GattPeripheral
                assertNull(offered.uuid)
                offered
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = readerMethods,
            options = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey)
        )
        assertNotNull(handoverResult)
        assertEquals(MdocHandoverType.CCE_HANDOVER, handoverResult.type)
        assertEquals(1, handoverResult.connectionMethods.size)

        val selected = handoverResult.connectionMethods[0] as MdocConnectionMethod.Ble.GattPeripheral
        assertNotNull(mdocObservedUuid)
        assertEquals(mdocObservedUuid, selected.uuid)

        val deFromMdoc = DeviceEngagement.fromDataItem(
            Cbor.decode(handoverResult.encodedDeviceEngagement)
        )
        val deBleMethod = deFromMdoc.connectionMethods[0] as MdocConnectionMethod.Ble.GattPeripheral
        assertEquals(mdocObservedUuid, deBleMethod.uuid)
    }

    /**
     * Verifies ISO/IEC 18013-5 Second Edition Clause 11.1.2 single-mode rule in CCE:
     * 1. When the reader offers all 4 BLE modes, [MdocNfcCceEngagementHelper] decodes them into
     *    4 distinct single-mode choices for `handoverPicker`.
     * 2. If `handoverPicker` attempts to select `DirectL2capPeripheral` without a PSM,
     *    [MdocNfcCceEngagementHelper] rejects it via `onError` (`6F00`).
     * 3. Also verifies that any [MdocConnectionMethod.Nfc] passed to
     *    [mdocReaderNfcHandover] in CCE mode is stripped from `CCEHandoverRequest` (Clauses 9.5.1 / 11.2.1).
     */
    @Test
    fun testFourModeReaderOfferNfcStrippingAndInvalidSelectRejection() = runTest {
        val eDeviceKey = getEDeviceKey()
        val bleUuid = UUID(50UL, 60UL)
        val readerMethods = listOf(
            MdocConnectionMethod.Ble.DirectL2capCentral(uuid = bleUuid, psm = 192),
            MdocConnectionMethod.Ble.DirectL2capPeripheral(),
            MdocConnectionMethod.Ble.GattCentral(uuid = bleUuid),
            MdocConnectionMethod.Ble.GattPeripheral(),
            MdocConnectionMethod.Nfc(65535, 65536),
        )

        // 1. Reader offers 4 BLE modes + NFC -> NFC is stripped, mdoc sees 4 BLE modes, picks GattCentral
        var seenMethodsCount = 0
        val engagementHelper1 = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("onError should not be called with $error") },
            handoverPicker = { methods ->
                seenMethodsCount = methods.size
                assertTrue(methods.all { it is MdocConnectionMethod.Ble })
                methods.filterIsInstance<MdocConnectionMethod.Ble.GattCentral>().single()
            },
        )
        val tag1 = LoopbackIsoTag(engagementHelper1)
        val handoverResult1 = mdocReaderNfcHandover(
            tag = tag1,
            negotiatedHandoverConnectionMethods = readerMethods,
            options = MdocReaderNfcHandoverOptions()
        )
        assertNotNull(handoverResult1)
        assertEquals(4, seenMethodsCount)
        assertEquals(1, handoverResult1.connectionMethods.size)
        val selectedGattCentral = handoverResult1.connectionMethods[0] as MdocConnectionMethod.Ble.GattCentral
        assertEquals(bleUuid, selectedGattCentral.uuid)

        // 2. Selecting DirectL2capPeripheral without a PSM in handoverPicker is rejected in CCE_SELECT
        var invalidSelectError: Throwable? = null
        val engagementHelper2 = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> invalidSelectError = error },
            handoverPicker = { _ ->
                MdocConnectionMethod.Ble.DirectL2capPeripheral(uuid = bleUuid, psm = null)
            },
        )
        val tag2 = LoopbackIsoTag(engagementHelper2)
        assertFailsWith<NfcCommandFailedException> {
            mdocReaderNfcHandover(
                tag = tag2,
                negotiatedHandoverConnectionMethods = readerMethods,
                options = MdocReaderNfcHandoverOptions()
            )
        }
        assertNotNull(invalidSelectError)
    }

    /**
     * Verifies that if the mdoc explicitly includes its own BLE UUID in `DeviceEngagement` during
     * NFC CCE handover, [mdocReaderNfcHandover] preserves the mdoc's UUID rather than overwriting it
     * with the reader's UUID.
     */
    @Test
    fun testWithBleMdocProvidesOwnUuid() = runTest {
        val eDeviceKey = getEDeviceKey()

        val readerUuid = UUID(100UL, 101UL)
        val mdocUuid = UUID(200UL, 201UL)
        val readerMethods = listOf(
            MdocConnectionMethod.Ble.GattPeripheral(
                uuid = readerUuid,
            )
        )

        // The mdoc provides its own UUID in DeviceEngagement
        val mdocBleMethodWithUuid = MdocConnectionMethod.Ble.GattPeripheral(
            uuid = mdocUuid,
        )

        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { _ ->
                mdocBleMethodWithUuid
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = readerMethods,
            options = MdocReaderNfcHandoverOptions()
        )
        assertNotNull(handoverResult)
        assertEquals(MdocHandoverType.CCE_HANDOVER, handoverResult.type)
        assertEquals(1, handoverResult.connectionMethods.size)

        // Verify that mdoc's UUID is kept and not overwritten by readerUuid
        val cm = handoverResult.connectionMethods[0] as MdocConnectionMethod.Ble.GattPeripheral
        assertEquals(mdocUuid, cm.uuid)
    }

    /**
     * Verifies that during an NFC CCE + BLE session, if the holder removes their phone from the
     * NFC field (`tag.failNextTransceive = true`), [NfcCceTransportMdocReader] immediately closes
     * the [NfcIsoTag] (so platform NFC scanning UI such as the iOS system sheet is dismissed right
     * away), seamlessly completes the transaction over the secondary BLE transport, and does not close
     * the tag a second time when [NfcCceTransportMdocReader.close] is called at the end.
     */
    @Test
    fun testTagClosedOnNfcDisconnectWithBleFallback() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()

        lateinit var mdocReaderTransport: NfcCceTransportMdocReader
        lateinit var mdocTransport: NfcCceTransportMdoc

        val methods = listOf(
            MdocConnectionMethod.Ble.DirectL2capCentral(
                uuid = UUID(1UL, 2UL),
                psm = 192,
            )
        )

        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { connectionMethods ->
                connectionMethods.first()
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = methods,
            options = MdocReaderNfcHandoverOptions()
        )
        assertNotNull(handoverResult)
        assertEquals(0, tag.closeCount)

        val mdocToReader = Channel<ByteString>(Channel.UNLIMITED)
        val readerToMdoc = Channel<ByteString>(Channel.UNLIMITED)

        val bleMdocReaderTransport = LoopbackTransport(
            role = MdocRole.MDOC_READER,
            connectionMethod = methods[0],
            incomingMessages = mdocToReader,
            outgoingMessages = readerToMdoc
        )

        val bleMdocTransport = LoopbackTransport(
            role = MdocRole.MDOC,
            connectionMethod = methods[0],
            incomingMessages = readerToMdoc,
            outgoingMessages = mdocToReader
        )

        mdocReaderTransport = NfcCceTransportMdocReader(
            nfcTag = tag,
            negotiatedTransport = bleMdocReaderTransport
        )
        mdocReaderTransport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)

        mdocTransport = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                engagementHelper.sendMessage(message)
                true
            }
        )
        mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)
        mdocTransport.setTransport(bleMdocTransport)

        // Simulate the holder leaving the NFC field before DeviceRequest is sent.
        tag.failNextTransceive = true

        val request = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3)))
        }).toByteArray()
        mdocReaderTransport.sendMessage(request)

        // The NFC tag must be closed immediately upon NFC transceive failure, before the BLE transaction completes.
        withContext(Dispatchers.Default) {
            withTimeout(5.seconds) {
                tag.closedDeferred.await()
            }
        }
        assertEquals(1, tag.closeCount)
        assertEquals(true, mdocReaderTransport.stats.nfcDisconnectedDuringTransaction)

        // Meanwhile, the transaction continues and succeeds over BLE.
        assertContentEquals(request, mdocTransport.waitForMessage())
        val response = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3, 4)))
        }).toByteArray()
        mdocTransport.sendMessage(response)
        assertContentEquals(response, mdocReaderTransport.waitForMessage())

        // Closing the CCE transport afterwards must be idempotent and not close the tag a second time.
        mdocReaderTransport.close()
        assertEquals(1, tag.closeCount)
        assertEquals(MdocTransport.State.CLOSED, mdocReaderTransport.state.value)
        mdocTransport.close()
    }

    /**
     * Verifies that during an NFC CCE NFC-only session (`negotiatedTransport = null`), if the NFC tag
     * disconnects mid-transaction, [NfcCceTransportMdocReader] immediately closes the [NfcIsoTag],
     * transitions to [MdocTransport.State.FAILED], throws [MdocTransportException] from
     * `waitForMessage()`, and does not close the tag a second time when `close()` is called afterward.
     */
    @Test
    fun testTagClosedOnNfcDisconnectWithoutBle() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()

        lateinit var mdocReaderTransport: NfcCceTransportMdocReader
        lateinit var mdocTransport: NfcCceTransportMdoc

        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            handoverPicker = { _ ->
                null
            },
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = emptyList(),
            options = MdocReaderNfcHandoverOptions()
        )
        assertNotNull(handoverResult)
        assertEquals(0, tag.closeCount)

        mdocReaderTransport = NfcCceTransportMdocReader(
            nfcTag = tag,
            negotiatedTransport = null
        )
        mdocReaderTransport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)

        mdocTransport = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                engagementHelper.sendMessage(message)
                true
            }
        )
        mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)

        tag.failNextTransceive = true

        val request = Cbor.encode(buildCborMap {
            put("data", Bstr(ByteString(1, 2, 3)))
        }).toByteArray()
        mdocReaderTransport.sendMessage(request)

        withContext(Dispatchers.Default) {
            withTimeout(5.seconds) {
                tag.closedDeferred.await()
            }
        }
        assertEquals(1, tag.closeCount)

        assertFailsWith<MdocTransportException> {
            mdocReaderTransport.waitForMessage()
        }
        assertEquals(MdocTransport.State.FAILED, mdocReaderTransport.state.value)

        // Calling close() after failure must be idempotent and not close the tag a second time.
        mdocReaderTransport.close()
        assertEquals(1, tag.closeCount)
        mdocTransport.close()
    }

    /**
     * Verifies that [mdocReaderNfcHandover] splits `CCEHandoverRequest` and `GET RESPONSE`
     * APDUs so that every encoded Command and Response APDU fits within [NfcIsoTag.maxTransceiveLength]
     * across small (100), short-APDU-only Android (261), and extended-length boundary (300) limits.
     */
    @Test
    fun testCceHandoverRespectsMaxTransceiveLength() = runTest {
        val eDeviceKey = getEDeviceKey()
        val eReaderKey = getEReaderKey()
        val bleUuid = UUID(1UL, 2UL)
        val methods = listOf(
            MdocConnectionMethod.Ble.DirectL2capCentral(uuid = bleUuid, psm = 192),
            MdocConnectionMethod.Ble.GattCentral(uuid = bleUuid),
        )
        val largeReaderEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
            addOtherInfo(-7L, Bstr(ByteString(ByteArray(210) { (it and 0xff).toByte() })))
        }

        for (maxLen in listOf(100, 261, 300)) {
            val engagementHelper = MdocNfcCceEngagementHelper(
                eDeviceKey = eDeviceKey.publicKey,
                onHandoverComplete = { _, _, _, _ -> },
                onMessageReceived = {},
                onError = { error -> fail("Unexpected error at maxLen=$maxLen: $error") },
                handoverPicker = { offered -> offered.first() },
            )
            val tag = LoopbackIsoTag(engagementHelper, maxTransceiveLength = maxLen)
            val handoverResult = mdocReaderNfcHandover(
                tag = tag,
                negotiatedHandoverConnectionMethods = methods,
                options = MdocReaderNfcHandoverOptions(
                    cceEReaderKey = eReaderKey,
                    readerEngagement = largeReaderEngagement,
                )
            )
            assertNotNull(handoverResult)
            assertEquals(MdocHandoverType.CCE_HANDOVER, handoverResult.type)
            assertTrue(tag.commands.count { it.ins == Nfc.INS_ENVELOPE } >= 2)
            assertTrue(tag.commands.all { it.encode().size <= maxLen })

            if (maxLen == 100) {
                val getResponses = tag.commands.filter { it.ins == Nfc.INS_GET_RESPONSE }
                assertTrue(getResponses.isNotEmpty())
                assertTrue(getResponses.all { it.le <= 91 })
            }
            if (maxLen == 261) {
                val dataCommands = tag.commands.filter { it.ins == Nfc.INS_ENVELOPE || it.ins == Nfc.INS_GET_RESPONSE }
                assertTrue(dataCommands.all { it.payload.size < 0x100 && it.le <= 0x100 })
            }
        }
    }

    /**
     * Verifies that out-of-range `CCESelectResponse` limits and tags whose
     * [NfcIsoTag.maxTransceiveLength] cannot accommodate the 9-byte Case 4E Command APDU overhead
     * are rejected cleanly rather than overflowing or truncating.
     */
    @Test
    fun testCceRejectsInvalidMaxSizesAndTooSmallTag() = runTest {
        val eDeviceKey = getEDeviceKey()
        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("Unexpected error: $error") },
            handoverPicker = { null },
        )

        class CustomSelectResponseTag(
            private val cmdMax: Long,
            private val respMax: Long,
            override val maxTransceiveLength: Int = 65536,
        ) : NfcIsoTag() {
            override suspend fun close() {}
            override suspend fun updateDialogMessage(message: String) {}
            override suspend fun transceive(command: CommandApdu): ResponseApdu {
                if (command.isApplicationSelect) {
                    val map = buildCborMap {
                        put(0, cmdMax)
                        put(1, respMax)
                    }
                    return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS, Cbor.encode(map))
                }
                return engagementHelper.processApdu(command)
            }
        }

        for (badCmd in listOf(0L, -1L, 65536L, 0x100000000L)) {
            assertFailsWith<IllegalArgumentException> {
                mdocReaderNfcHandover(
                    tag = CustomSelectResponseTag(cmdMax = badCmd, respMax = 65536L),
                    negotiatedHandoverConnectionMethods = emptyList(),
                )
            }
        }
        for (badResp in listOf(0L, -1L, 65537L, 0x100000000L)) {
            assertFailsWith<IllegalArgumentException> {
                mdocReaderNfcHandover(
                    tag = CustomSelectResponseTag(cmdMax = 65535L, respMax = badResp),
                    negotiatedHandoverConnectionMethods = emptyList(),
                )
            }
        }

        val tooSmallTag = CustomSelectResponseTag(cmdMax = 65535L, respMax = 65536L, maxTransceiveLength = 9)
        assertFailsWith<IllegalArgumentException> {
            tooSmallTag.nfcCceTransact(
                message = ByteString(byteArrayOf(1, 2, 3)),
                commandDataFieldMaxLength = 100,
                responseDataFieldMaxLength = 100,
            )
        }
    }

    @Test
    fun testCceHelperRejectsZeroLeEmptyChunksAndOversizedEnvelope() = runTest {
        val eDeviceKey = getEDeviceKey()
        val selectCmd = CommandApdu(
            cla = 0x00,
            ins = Nfc.INS_SELECT,
            p1 = Nfc.INS_SELECT_P1_APPLICATION,
            p2 = 0x04,
            payload = Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID,
            le = 0,
        )

        // 1. GET RESPONSE when outgoingChunks is empty must return 6F00 and report error
        var seenErrors = 0
        val helperEmptyGet = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { seenErrors++ },
            handoverPicker = { null },
        )
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, helperEmptyGet.processApdu(selectCmd).status)
        val emptyGetResp = helperEmptyGet.processApdu(
            CommandApdu(cla = 0x00, ins = Nfc.INS_GET_RESPONSE, p1 = 0, p2 = 0, payload = ByteString(), le = 256)
        )
        assertEquals(Nfc.RESPONSE_STATUS_ERROR_NO_PRECISE_DIAGNOSIS, emptyGetResp.status)
        assertEquals(1, seenErrors)

        // 2. CLA_CHAIN_LAST ENVELOPE with le = 0 must return 6F00
        seenErrors = 0
        val helperZeroLe = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { seenErrors++ },
            handoverPicker = { null },
        )
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, helperZeroLe.processApdu(selectCmd).status)
        val zeroLeResp = helperZeroLe.processApdu(
            CommandApdu(
                cla = Nfc.CLA_CHAIN_LAST,
                ins = Nfc.INS_ENVELOPE,
                p1 = 0,
                p2 = 0,
                payload = ByteString(byteArrayOf(0x53, 0x01, 0x00)),
                le = 0,
            )
        )
        assertEquals(Nfc.RESPONSE_STATUS_ERROR_NO_PRECISE_DIAGNOSIS, zeroLeResp.status)
        assertEquals(1, seenErrors)

        // 3. Chained ENVELOPE exceeding 16 MiB must return 6F00
        seenErrors = 0
        val helperOversized = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { seenErrors++ },
            handoverPicker = { null },
        )
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, helperOversized.processApdu(selectCmd).status)
        val oneMibChunk = CommandApdu(
            cla = Nfc.CLA_CHAIN_NOT_LAST,
            ins = Nfc.INS_ENVELOPE,
            p1 = 0,
            p2 = 0,
            payload = ByteString(ByteArray(1024 * 1024)),
            le = 0,
        )
        repeat(16) {
            assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, helperOversized.processApdu(oneMibChunk).status)
        }
        val overflowResp = helperOversized.processApdu(
            CommandApdu(
                cla = Nfc.CLA_CHAIN_LAST,
                ins = Nfc.INS_ENVELOPE,
                p1 = 0,
                p2 = 0,
                payload = ByteString(byteArrayOf(0x53, 0x01, 0x00)),
                le = 256,
            )
        )
        assertEquals(Nfc.RESPONSE_STATUS_ERROR_NO_PRECISE_DIAGNOSIS, overflowResp.status)
        assertEquals(1, seenErrors)
    }
}

fun CoroutineScope.pipeChannels(
    source: ReceiveChannel<ByteString>,
    destination: SendChannel<ByteString>
) = launch {
    try {
        // consumeEach automatically cancels the source channel if an exception
        // is thrown inside the block (e.g., if the destination closes early).
        source.consumeEach { chunk ->
            destination.send(chunk)
        }

        // If the source finishes normally, close the destination normally.
        destination.close()
    } catch (e: Throwable) {
        // If anything fails, close the destination with the exception.
        destination.close(e)
    }
}
