package org.multipaz.mdoc.transport

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.nfc.MdocNfcCceEngagementHelper
import org.multipaz.mdoc.nfc.MdocReaderNfcHandoverOptions
import org.multipaz.mdoc.nfc.mdocReaderNfcHandover
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcDeactivationReason
import org.multipaz.nfc.NfcIsoTag
import org.multipaz.nfc.NfcTagLostException
import org.multipaz.nfc.ResponseApdu
import org.multipaz.util.UUID
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Unit tests for [NfcCceTransportMdoc] and [NfcCceTransportMdocReader], which implement the
 * ISO/IEC 18013-5 Second Edition Clause 9.5 NFC Concurrent Channel Engagement (CCE) transport
 * for the wallet (mdoc) and reader roles.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class NfcCceTransportTest {
    private lateinit var senderKey: ByteString

    @BeforeTest
    fun setup() = runTest {
        senderKey = buildDeviceEngagement(
            eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).use { it.publicKey }
        ) {}.eDeviceKeyBytes
    }

    /**
     * Verifies message deduplication and [MdocTransportStats] tracking on [NfcCceTransportMdoc]
     * when both NFC and a secondary transport are active:
     * - Message 1 arrives on NFC first and is conveyed; its later arrival on the secondary transport is dropped.
     * - Message 2 arrives on the secondary transport first and is conveyed; its later arrival on NFC is dropped.
     * - Outgoing messages are transmitted over both NFC and the secondary transport.
     */
    @Test
    fun mdocDeduplicatesMessagesAndTracksStats() = runTest {
        withContext(Dispatchers.Default) {
            val nfcSentMessages = mutableListOf<ByteString>()
            val mdoc = NfcCceTransportMdoc(
                sendMessageViaNfc = { msg ->
                    nfcSentMessages.add(msg)
                    true
                }
            )
            assertEquals(MdocRole.MDOC, mdoc.role)
            assertTrue(mdoc.isNfcOnly)
            mdoc.setExpectTransport(true)
            assertFalse(mdoc.isNfcOnly)

            mdoc.open(senderKey)
            assertEquals(MdocTransport.State.CONNECTED, mdoc.state.value)

            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC)
            secondary.open(senderKey)
            mdoc.setTransport(secondary)

            // Message 1: arrives via NFC first, then via secondary transport
            val msg1 = ByteString(1, 2, 3)
            mdoc.onMessageReceivedViaNfc(msg1)
            assertContentEquals(msg1.toByteArray(), mdoc.waitForMessage())

            secondary.incomingChannel.send(msg1.toByteArray())
            // Now send Message 2 via secondary transport first, then via NFC
            val msg2 = ByteString(4, 5, 6)
            secondary.incomingChannel.send(msg2.toByteArray())
            val receivedMsg2 = withTimeout(5.seconds) { mdoc.waitForMessage() }
            assertContentEquals(msg2.toByteArray(), receivedMsg2)

            // Duplicate of msg2 over NFC should be ignored
            mdoc.onMessageReceivedViaNfc(msg2)

            // Send a message from mdoc: should go to both NFC and secondary transport
            val outgoing = byteArrayOf(7, 8, 9)
            mdoc.sendMessage(outgoing)
            assertEquals(1, nfcSentMessages.size)
            assertContentEquals(outgoing, nfcSentMessages[0].toByteArray())
            assertEquals(1, secondary.sentMessages.size)
            assertContentEquals(outgoing, secondary.sentMessages[0])

            val stats = mdoc.stats
            assertEquals(1, stats.nfcHybridNumSentViaNfc)
            assertEquals(1, stats.nfcHybridNumSentViaTransport)
            assertEquals(2, stats.numMessagesReceived)
            assertEquals(false, stats.nfcDisconnectedDuringTransaction)

            mdoc.close()
            assertEquals(MdocTransport.State.CLOSED, mdoc.state.value)
            assertTrue(secondary.closed)
        }
    }

    /**
     * Verifies that messages sent by [NfcCceTransportMdoc] before [NfcCceTransportMdoc.setTransport]
     * is called are buffered and flushed in order as soon as the secondary transport is attached, even if
     * the NFC link dropped (`sendMessageViaNfc` returned `false`) before the second message was sent.
     * Also verifies that calling [NfcCceTransportMdoc.setTransport] after `close()` immediately closes
     * the late transport rather than leaking it.
     */
    @Test
    fun mdocFlushesBacklogWhenSecondaryTransportConnectsLate() = runTest {
        val nfcSentMessages = mutableListOf<ByteString>()
        var nfcUp = true
        val mdoc = NfcCceTransportMdoc(
            sendMessageViaNfc = { msg ->
                if (nfcUp) {
                    nfcSentMessages.add(msg)
                    true
                } else {
                    false
                }
            }
        )
        mdoc.setExpectTransport(true)
        mdoc.open(senderKey)

        // Send two messages before secondary transport is attached; second one while NFC is down
        val msg1 = byteArrayOf(10, 11)
        val msg2 = byteArrayOf(12, 13)
        mdoc.sendMessage(msg1)
        nfcUp = false
        mdoc.sendMessage(msg2)

        assertEquals(1, nfcSentMessages.size)
        assertEquals(true, mdoc.stats.nfcDisconnectedDuringTransaction)

        // Now attach secondary transport: backlog of [msg1, msg2] must be flushed in order
        val secondary = FakeSecondaryTransport(role = MdocRole.MDOC)
        secondary.open(senderKey)
        mdoc.setTransport(secondary)

        assertEquals(2, secondary.sentMessages.size)
        assertContentEquals(msg1, secondary.sentMessages[0])
        assertContentEquals(msg2, secondary.sentMessages[1])
        assertEquals(2, mdoc.stats.nfcHybridNumSentViaTransport)

        mdoc.close()

        // Calling setTransport after mdoc is already CLOSED immediately closes the new transport
        val lateSecondary = FakeSecondaryTransport(role = MdocRole.MDOC)
        mdoc.setTransport(lateSecondary)
        assertTrue(lateSecondary.closed)
    }

    /**
     * Verifies the NFC-only multi-tap flow on [NfcCceTransportMdoc]:
     * 1. Tap 1 delivers the initial request over NFC (`onMessageReceivedViaNfc`).
     * 2. The mdoc calls [NfcCceTransportMdoc.markResponsePending] (e.g. while showing a consent/biometric
     *    prompt) and the user removes the phone from the RF field (`onNfcDeactivated(LINK_LOSS)`).
     * 3. When the mdoc calls `sendMessage(response)` while NFC is disconnected, `sendMessage()` suspends
     *    waiting for `isNfcConnected` to become `true`.
     * 4. When the user re-taps the reader, the reader resends the request (`onMessageReceivedViaNfc`), which
     *    marks `isNfcConnected = true`, drops the duplicate request because `responsePending` was set, and
     *    wakes `sendMessage()` to transmit the response over the new tap.
     */
    @Test
    fun mdocNfcOnlyMultiTapIgnoresReTapMessageWhileResponsePendingAndWaitsForReTap() = runTest {
        var nfcConnected = false
        val nfcSent = mutableListOf<ByteString>()
        val mdoc = NfcCceTransportMdoc(
            sendMessageViaNfc = { msg ->
                if (nfcConnected) {
                    nfcSent.add(msg)
                    true
                } else {
                    false
                }
            }
        )
        assertTrue(mdoc.isNfcOnly)
        mdoc.open(senderKey)

        // Initial tap: reader sends request
        val req1 = ByteString(1, 1, 1)
        mdoc.onMessageReceivedViaNfc(req1)
        assertContentEquals(req1.toByteArray(), mdoc.waitForMessage())

        // Mark response pending (holder is doing biometric/consent prompt) and NFC deactivates
        mdoc.markResponsePending()
        mdoc.onNfcDeactivated(NfcDeactivationReason.LINK_LOSS)
        assertFalse(mdoc.isNfcConnected.value)

        // Start sending response while NFC is disconnected; it should suspend waiting for re-tap
        val responseBytes = byteArrayOf(2, 2, 2)
        val sendDeferred = async { mdoc.sendMessage(responseBytes) }
        runCurrent()
        assertFalse(sendDeferred.isCompleted)

        // Reader re-taps and resends request: onMessageReceivedViaNfc sets isNfcConnected = true
        // and ignores the duplicate request because responsePending was true when marked
        nfcConnected = true
        mdoc.onMessageReceivedViaNfc(req1)
        runCurrent()

        withTimeout(5.seconds) {
            sendDeferred.await()
        }
        assertEquals(1, nfcSent.size)
        assertContentEquals(responseBytes, nfcSent[0].toByteArray())

        mdoc.close()
    }

    /**
     * Verifies that in NFC-only mode, if `sendMessage()` suspends waiting for a re-tap and `sendMessageViaNfc`
     * still returns `false` after the re-tap occurs, [NfcCceTransportMdoc] transitions to
     * [MdocTransport.State.FAILED] and throws [MdocTransportException].
     */
    @Test
    fun mdocNfcOnlyFailsWhenSendAfterReTapStillFails() = runTest {
        val mdoc = NfcCceTransportMdoc(
            sendMessageViaNfc = { false }
        )
        mdoc.open(senderKey)

        supervisorScope {
            val sendDeferred = async { mdoc.sendMessage(byteArrayOf(1, 2, 3)) }
            runCurrent()
            assertFalse(mdoc.isNfcConnected.value)
            // Simulate re-tap via onMessageReceivedViaNfc, but sendMessageViaNfc still returns false
            mdoc.onMessageReceivedViaNfc(ByteString(9, 9))
            runCurrent()
            assertFailsWith<MdocTransportException> {
                sendDeferred.await()
            }
        }
        assertEquals(MdocTransport.State.FAILED, mdoc.state.value)
        mdoc.close()
    }

    /**
     * Verifies [NfcCceTransportMdocReader] when paired with a secondary transport:
     * 1. While the secondary transport is still opening (`openGate` incomplete), `request1` is sent and
     *    `response1` is received over NFC.
     * 2. When `secondary.open()` completes (`openGate.complete(Unit)`), `request1` is flushed from
     *    `negotiatedTransportPendingOutgoingMessages` onto the secondary transport, and a duplicate
     *    `response1` arriving over the secondary transport is suppressed.
     * 3. When the NFC tag is subsequently lost (`tag.failTransceive = true`), `request2` / `response2`
     *    seamlessly fail over to the secondary transport without failing the CCE reader transport.
     */
    @Test
    fun readerCceTransportDeduplicationBacklogAndFailover() = runTest {
        withContext(Dispatchers.Default) {
            val tag = FakeNfcCceTag()
            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC_READER).apply {
                openGate = CompletableDeferred()
            }
            val reader = NfcCceTransportMdocReader(
                nfcTag = tag,
                negotiatedTransport = secondary
            )
            assertEquals(MdocRole.MDOC_READER, reader.role)
            assertEquals(secondary.connectionMethod, reader.connectionMethod)

            reader.open(senderKey)
            assertEquals(MdocTransport.State.CONNECTED, reader.state.value)

            // Queue a response on NFC tag for the first request
            val request1 = byteArrayOf(10, 20, 30)
            val response1 = byteArrayOf(40, 50, 60)
            tag.responses.send(ByteString(response1))

            // Send request1 while secondary transport is still opening (not yet CONNECTED)
            reader.sendMessage(request1)

            // Receive response1 over NFC
            val got1 = withTimeout(5.seconds) { reader.waitForMessage() }
            assertContentEquals(response1, got1)

            // Now allow secondary transport to finish open(): it should flush request1 from pending backlog
            secondary.openGate!!.complete(Unit)
            withTimeout(5.seconds) {
                secondary.firstMessageSent.await()
            }
            assertEquals(1, secondary.sentMessages.size)
            assertContentEquals(request1, secondary.sentMessages[0])

            // If secondary transport also delivers response1, it is deduplicated
            secondary.incomingChannel.send(response1)

            // Now simulate NFC tag lost on next message; reader should seamlessly continue on secondary transport
            tag.failTransceive = true
            val request2 = byteArrayOf(70, 80)
            val response2 = byteArrayOf(90, 100)
            reader.sendMessage(request2)
            secondary.incomingChannel.send(response2)

            val got2 = withTimeout(5.seconds) { reader.waitForMessage() }
            assertContentEquals(response2, got2)

            val stats = reader.stats
            assertEquals(2, stats.numMessagesSent)
            assertEquals(2, stats.numMessagesReceived)

            reader.close()
            assertEquals(MdocTransport.State.CLOSED, reader.state.value)
            assertTrue(secondary.closed)
        }
    }

    /**
     * Verifies that when [NfcCceTransportMdocReader] is operating in NFC-only mode
     * (`negotiatedTransport == null`) and the NFC tag is lost during `nfcCceTransact`, there is no secondary
     * transport to fail over to, so `waitForMessage()` throws [MdocTransportException] and the transport
     * transitions to [MdocTransport.State.FAILED].
     */
    @Test
    fun readerNfcOnlyFailsWhenNfcFails() = runTest {
        withContext(Dispatchers.Default) {
            val tag = FakeNfcCceTag().apply {
                failTransceive = true
            }
            val reader = NfcCceTransportMdocReader(
                nfcTag = tag,
                negotiatedTransport = null
            )
            assertNull(reader.connectionMethod)

            reader.open(senderKey)
            reader.sendMessage(byteArrayOf(1, 2, 3))

            assertFailsWith<MdocTransportException> {
                withTimeout(5.seconds) {
                    reader.waitForMessage()
                }
            }
            assertEquals(MdocTransport.State.FAILED, reader.state.value)
        }
    }

    /**
     * Verifies ISO/IEC 18013-5 Second Edition Clause 9.5.5 sequence-number deduplication and
     * byte-for-byte identity verification:
     * - Identical messages with the same `"seq"` on both channels are deduplicated.
     * - Non-identical messages with the same `"seq"` cause the transport to fail with
     *   [MdocTransportException].
     */
    @Test
    fun sequenceNumberDeduplicationAndMismatchFailure() = runTest {
        withContext(Dispatchers.Default) {
            val mdoc = NfcCceTransportMdoc(
                sendMessageViaNfc = { true }
            )
            mdoc.setExpectTransport(true)
            mdoc.open(senderKey)

            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC)
            secondary.open(senderKey)
            mdoc.setTransport(secondary)

            val msgSeq1 = Cbor.encode(buildCborMap {
                put("data", ByteString(1, 2, 3))
                put("seq", 1L)
            })
            mdoc.onMessageReceivedViaNfc(msgSeq1)
            assertContentEquals(msgSeq1.toByteArray(), mdoc.waitForMessage())

            // Identical msgSeq1 on secondary transport is deduplicated without error
            secondary.incomingChannel.send(msgSeq1.toByteArray())

            // Now send msgSeq3 on NFC, then a DIFFERENT payload with seq = 3 on secondary transport
            val msgSeq3Nfc = Cbor.encode(buildCborMap {
                put("data", ByteString(4, 5, 6))
                put("seq", 3L)
            })
            val msgSeq3BleTampered = Cbor.encode(buildCborMap {
                put("data", ByteString(4, 5, 99))
                put("seq", 3L)
            })
            mdoc.onMessageReceivedViaNfc(msgSeq3Nfc)
            assertContentEquals(msgSeq3Nfc.toByteArray(), mdoc.waitForMessage())

            secondary.incomingChannel.send(msgSeq3BleTampered.toByteArray())
            assertFailsWith<MdocTransportException> {
                withTimeout(5.seconds) {
                    mdoc.waitForMessage()
                }
            }
            assertEquals(MdocTransport.State.FAILED, mdoc.state.value)
            mdoc.close()
        }
    }

    /**
     * Verifies ISO/IEC 18013-5 Second Edition Clause 9.5.5 Note 1 backlog pruning:
     * When a message with `"seq": 1` is sent over NFC before the secondary transport connects, and
     * a response with `"seq": 2` arrives over NFC confirming receipt of `"seq": 1`, `"seq": 1` is
     * pruned from the pending secondary transport backlog so it is not re-sent when BLE connects.
     */
    @Test
    fun backlogPrunedWhenConfirmedByHigherSequenceNumberOverNfc() = runTest {
        withContext(Dispatchers.Default) {
            val tag = FakeNfcCceTag()
            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC_READER).apply {
                openGate = CompletableDeferred()
            }
            val reader = NfcCceTransportMdocReader(
                nfcTag = tag,
                negotiatedTransport = secondary
            )
            reader.open(senderKey)

            val reqSeq1 = Cbor.encode(buildCborMap {
                put("data", ByteString(1, 2, 3))
                put("seq", 1L)
            })
            val respSeq2 = Cbor.encode(buildCborMap {
                put("data", ByteString(4, 5, 6))
                put("seq", 2L)
            })
            tag.responses.send(respSeq2)

            // Send reqSeq1 while BLE is still connecting; response respSeq2 arrives over NFC
            reader.sendMessage(reqSeq1.toByteArray())
            val gotResp = withTimeout(5.seconds) { reader.waitForMessage() }
            assertContentEquals(respSeq2.toByteArray(), gotResp)

            // Now send reqSeq3 when NFC fails so reqSeq3 remains in the BLE backlog
            tag.failTransceive = true
            val reqSeq3 = Cbor.encode(buildCborMap {
                put("data", ByteString(7, 8, 9))
                put("seq", 3L)
            })
            reader.sendMessage(reqSeq3.toByteArray())

            // Complete BLE open(): reqSeq1 was confirmed by respSeq2 so only reqSeq3 should be flushed!
            secondary.openGate!!.complete(Unit)
            withTimeout(5.seconds) {
                secondary.firstMessageSent.await()
            }
            assertEquals(1, secondary.sentMessages.size)
            assertContentEquals(reqSeq3.toByteArray(), secondary.sentMessages[0])

            reader.close()
        }
    }

    /**
     * Verifies ISO/IEC 18013-5 Second Edition Clause 9.5.5 `"disconnectNfc": true` handling:
     * Once a message with `"disconnectNfc": true` is sent (or received), subsequent outgoing
     * messages are no longer transmitted over NFC and are only sent over the secondary transport.
     */
    @Test
    fun disconnectNfcStopsSendingOverNfc() = runTest {
        withContext(Dispatchers.Default) {
            val nfcSentMessages = mutableListOf<ByteString>()
            val mdoc = NfcCceTransportMdoc(
                sendMessageViaNfc = { msg ->
                    nfcSentMessages.add(msg)
                    true
                }
            )
            mdoc.setExpectTransport(true)
            mdoc.open(senderKey)
            assertFalse(mdoc.shouldSendDisconnectNfc)

            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC)
            secondary.open(senderKey)
            mdoc.setTransport(secondary)
            assertTrue(mdoc.shouldSendDisconnectNfc)

            // First message has disconnectNfc = true: it IS sent over both NFC and BLE
            val msgWithDisconnect = Cbor.encode(buildCborMap {
                put("data", ByteString(1, 2, 3))
                put("seq", 2L)
                put("disconnectNfc", true)
            })
            mdoc.sendMessage(msgWithDisconnect.toByteArray())
            assertEquals(1, nfcSentMessages.size)
            assertEquals(1, secondary.sentMessages.size)
            assertFalse(mdoc.shouldSendDisconnectNfc)

            // Subsequent message must ONLY be sent over secondary transport, NOT over NFC
            val msgAfterDisconnect = Cbor.encode(buildCborMap {
                put("data", ByteString(4, 5, 6))
                put("seq", 4L)
            })
            mdoc.sendMessage(msgAfterDisconnect.toByteArray())
            assertEquals(1, nfcSentMessages.size) // Still 1!
            assertEquals(2, secondary.sentMessages.size)
            assertContentEquals(msgAfterDisconnect.toByteArray(), secondary.sentMessages[1])

            mdoc.close()
        }
    }

    /**
     * Controllable in-memory [MdocTransport] stand-in for a secondary (e.g. BLE) transport.
     */
    private class FakeSecondaryTransport(
        override val role: MdocRole
    ) : MdocTransport() {
        private val _state = MutableStateFlow(State.IDLE)
        override val state: StateFlow<State> = _state.asStateFlow()

        override val connectionMethod: MdocConnectionMethod = MdocConnectionMethod.Ble.GattPeripheral(
            uuid = UUID.fromString("12345678-1234-5678-1234-567812345678")
        )

        override val scanningTime: Duration? = null

        var openGate: CompletableDeferred<Unit>? = null
        val firstMessageSent = CompletableDeferred<Unit>()
        val sentMessages = mutableListOf<ByteArray>()
        val incomingChannel = Channel<ByteArray>(Channel.UNLIMITED)
        var closed = false

        override suspend fun advertise() {}

        override suspend fun open(eSenderKeyBytes: ByteString) {
            _state.value = State.CONNECTING
            openGate?.await()
            _state.value = State.CONNECTED
        }

        override suspend fun sendMessage(message: ByteArray) {
            sentMessages.add(message)
            firstMessageSent.complete(Unit)
        }

        override suspend fun waitForMessage(): ByteArray {
            return incomingChannel.receive()
        }

        override suspend fun close() {
            closed = true
            incomingChannel.close()
            _state.value = State.CLOSED
        }
    }

    /**
     * In-memory [NfcIsoTag] that encapsulates queued [responses] in BER-TLV `DO'53'` or throws
     * [NfcTagLostException] when [failTransceive] is `true`.
     */
    private class FakeNfcCceTag(
        override val maxTransceiveLength: Int = 65536,
    ) : NfcIsoTag() {
        var failTransceive = false
        var closed = false
        val responses = Channel<ByteString>(Channel.UNLIMITED)

        override suspend fun close() {
            closed = true
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            if (failTransceive) {
                throw NfcTagLostException("Tag lost")
            }
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            val respPayload = responses.receive()
            val response = ResponseApdu(
                status = Nfc.RESPONSE_STATUS_SUCCESS,
                payload = encapsulateInDo53(respPayload)
            )
            val encodedResponse = response.encode()
            check(encodedResponse.size <= maxTransceiveLength) {
                "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            return response
        }
    }

    /**
     * Verifies that when [NfcCceTransportMdocReader] has a secondary transport and a constrained
     * [NfcIsoTag.maxTransceiveLength] (`100`, `261`, `300`), sending messages larger than
     * `maxTransceiveLength` succeeds over NFC without overflowing APDUs or failing over to BLE.
     */
    @Test
    fun readerCceTransportRespectsMaxTransceiveLengthWithoutBleFailover() = runTest {
        withContext(Dispatchers.Default) {
            val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)

            for (maxLen in listOf(100, 261, 300)) {
                lateinit var mdocTransport: NfcCceTransportMdoc
                lateinit var engagementHelper: MdocNfcCceEngagementHelper
                engagementHelper = MdocNfcCceEngagementHelper(
                    eDeviceKey = eDeviceKey.publicKey,
                    onHandoverComplete = { _, _, _, _ -> },
                    onMessageReceived = { message ->
                        mdocTransport.onMessageReceivedViaNfc(message)
                    },
                    onError = { error -> fail("Unexpected error at maxLen=$maxLen: $error") },
                    handoverPicker = { methods -> methods.first() },
                )

                val tag = object : NfcIsoTag() {
                    override val maxTransceiveLength: Int = maxLen
                    override suspend fun close() {}
                    override suspend fun updateDialogMessage(message: String) {}
                    override suspend fun transceive(command: CommandApdu): ResponseApdu {
                        val encodedCommand = command.encode()
                        check(encodedCommand.size <= maxTransceiveLength) {
                            "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
                        }
                        val response = engagementHelper.processApdu(command)
                        val encodedResponse = response.encode()
                        check(encodedResponse.size <= maxTransceiveLength) {
                            "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
                        }
                        return response
                    }
                }

                val secondaryReader = FakeSecondaryTransport(role = MdocRole.MDOC_READER)
                val handoverResult = mdocReaderNfcHandover(
                    tag = tag,
                    negotiatedHandoverConnectionMethods = listOf(secondaryReader.connectionMethod),
                    options = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey),
                )
                assertEquals(1, handoverResult!!.connectionMethods.size)

                mdocTransport = NfcCceTransportMdoc(
                    sendMessageViaNfc = { message ->
                        engagementHelper.sendMessage(message)
                        true
                    }
                )
                mdocTransport.setExpectTransport(true, secondaryReader.connectionMethod)
                mdocTransport.open(senderKey)

                val reader = NfcCceTransportMdocReader(
                    nfcTag = tag,
                    negotiatedTransport = secondaryReader,
                    apduCommandMaxSize = handoverResult.apduCommandMaxSize,
                    apduResponseMaxSize = handoverResult.apduResponseMaxSize,
                )
                reader.open(senderKey)

                val request = Cbor.encode(buildCborMap {
                    put("data", ByteString(ByteArray(400) { (it and 0xff).toByte() }))
                    put("seq", 0L)
                })
                val response = Cbor.encode(buildCborMap {
                    put("data", ByteString(ByteArray(400) { ((it + 1) and 0xff).toByte() }))
                    put("seq", 1L)
                })
                mdocTransport.sendMessage(response.toByteArray())
                reader.sendMessage(request.toByteArray())

                assertContentEquals(request.toByteArray(), withTimeout(5.seconds) { mdocTransport.waitForMessage() })
                assertContentEquals(response.toByteArray(), withTimeout(5.seconds) { reader.waitForMessage() })

                val stats = reader.stats
                assertEquals(false, stats.nfcDisconnectedDuringTransaction)
                assertEquals(1, stats.nfcHybridNumSentViaNfc)
                assertEquals(1, stats.nfcHybridNumReceivedFirstOnNfc)
                assertEquals(MdocTransport.State.CONNECTED, reader.state.value)

                reader.close()
                mdocTransport.close()
            }
        }
    }

    @Test
    fun cceTransportsRejectInvalidSeqOversizedAndStaleReplay() = runTest {
        withContext(Dispatchers.Default) {
            // 1. Negative seq on NfcCceTransportMdoc must fail transport
            val mdocNeg = NfcCceTransportMdoc(sendMessageViaNfc = { true })
            mdocNeg.open(senderKey)
            assertFailsWith<MdocTransportException> {
                mdocNeg.onMessageReceivedViaNfc(
                    Cbor.encode(buildCborMap { put("seq", -1L) })
                )
            }
            assertEquals(MdocTransport.State.FAILED, mdocNeg.state.value)
            mdocNeg.close()

            // 2. Overflowing seq (>= 2^32) on NfcCceTransportMdoc must not wrap to 0 and must fail
            val mdocOverflow = NfcCceTransportMdoc(sendMessageViaNfc = { true })
            mdocOverflow.open(senderKey)
            assertFailsWith<MdocTransportException> {
                mdocOverflow.onMessageReceivedViaNfc(
                    Cbor.encode(buildCborMap { put("seq", 1L shl 32) })
                )
            }
            assertEquals(MdocTransport.State.FAILED, mdocOverflow.state.value)
            mdocOverflow.close()

            // 3. Message exceeding MAX_NFC_MESSAGE_BYTES must fail transport
            val mdocOversized = NfcCceTransportMdoc(sendMessageViaNfc = { true })
            mdocOversized.open(senderKey)
            assertFailsWith<MdocTransportException> {
                mdocOversized.onMessageReceivedViaNfc(ByteString(ByteArray(MAX_NFC_MESSAGE_BYTES + 1)))
            }
            assertEquals(MdocTransport.State.FAILED, mdocOversized.state.value)
            mdocOversized.close()

            // 4. Tracked seq window eviction after 65 messages rejects stale replayed seq = 0
            val mdocWindow = NfcCceTransportMdoc(sendMessageViaNfc = { true })
            mdocWindow.open(senderKey)
            for (seq in 0..64) {
                mdocWindow.onMessageReceivedViaNfc(
                    Cbor.encode(buildCborMap { put("seq", seq.toLong()) })
                )
                assertTrue(mdocWindow.waitForMessage().isNotEmpty())
            }
            assertFailsWith<MdocTransportException> {
                mdocWindow.onMessageReceivedViaNfc(
                    Cbor.encode(buildCborMap { put("seq", 0L) })
                )
            }
            assertEquals(MdocTransport.State.FAILED, mdocWindow.state.value)
            mdocWindow.close()

            // 5. Reader side rejects negative seq over secondary transport
            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC_READER)
            val tag = FakeNfcCceTag()
            val reader = NfcCceTransportMdocReader(
                nfcTag = tag,
                negotiatedTransport = secondary,
                apduCommandMaxSize = 65535,
                apduResponseMaxSize = 65536,
            )
            reader.open(senderKey)
            secondary.incomingChannel.send(Cbor.encode(buildCborMap { put("seq", -5L) }).toByteArray())
            assertFailsWith<MdocTransportException> {
                withTimeout(5.seconds) { reader.waitForMessage() }
            }
            assertEquals(MdocTransport.State.FAILED, reader.state.value)
            reader.close()
        }
    }

    /**
     * Regression test verifying that [NfcCceTransportMdoc.sendMessage] does not suspend
     * after [MAX_NFC_INCOMING_MESSAGES] (64) messages are sent.
     */
    @Test
    fun mdocSendsMoreThanMaxIncomingMessagesWithoutSuspending() = runTest {
        withContext(Dispatchers.Default) {
            val nfcSentMessages = mutableListOf<ByteString>()
            val mdoc = NfcCceTransportMdoc(
                sendMessageViaNfc = { msg ->
                    nfcSentMessages.add(msg)
                    true
                }
            )
            mdoc.setExpectTransport(true)
            mdoc.open(senderKey)

            val secondary = FakeSecondaryTransport(role = MdocRole.MDOC)
            secondary.open(senderKey)
            mdoc.setTransport(secondary)

            val totalMessages = MAX_NFC_INCOMING_MESSAGES + 36
            withTimeout(5.seconds) {
                for (i in 0 until totalMessages) {
                    mdoc.sendMessage(byteArrayOf((i and 0xff).toByte(), ((i shr 8) and 0xff).toByte()))
                }
            }
            assertEquals(totalMessages, nfcSentMessages.size)
            assertEquals(totalMessages, secondary.sentMessages.size)
            assertEquals(totalMessages, mdoc.stats.numMessagesSent)
            assertEquals(totalMessages, mdoc.stats.nfcHybridNumSentViaNfc)
            assertEquals(totalMessages, mdoc.stats.nfcHybridNumSentViaTransport)

            mdoc.close()
        }
    }
}
