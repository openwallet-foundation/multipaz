package org.multipaz.mdoc.nfc

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportFactory
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.mdoc.transport.NfcCceTransportMdoc
import org.multipaz.mdoc.transport.NfcCceTransportMdocReader
import org.multipaz.mdoc.transport.NfcTransportMdocReader
import org.multipaz.mdoc.transport.encapsulateInDo53
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.NdefMessage
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcIsoTag
import org.multipaz.nfc.NfcScanOptions
import org.multipaz.nfc.NfcTagLostException
import org.multipaz.nfc.NfcTagReader
import org.multipaz.nfc.ResponseApdu
import org.multipaz.prompt.PromptDismissedException
import org.multipaz.util.UUID
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration

/**
 * Unit tests for [NfcTagReader.scanMdocReader].
 *
 * ### Test Architecture
 * [scanMdocReader] orchestrates NFC engagement on the reader side by:
 * 1. Pre-creating and calling [MdocTransport.advertise] on all `negotiatedHandoverConnectionMethods`
 *    ("warmed-up transports") before starting the NFC scan session.
 * 2. Invoking [NfcTagReader.scan], which polls tapped [NfcIsoTag] instances and runs [mdocReaderNfcHandover]
 *    inside `tagInteractionFunc` until a non-null result is returned.
 * 3. Selecting or creating the appropriate [MdocTransport] (reusing a warmed-up transport on Negotiated Handover,
 *    creating a new transport on Static Handover, or wrapping in [NfcCceTransportMdocReader] on NFC CCE Handover),
 *    and closing all unused warmed-up transports.
 * 4. Running `onHandover` either:
 *    - **Inside** `tagInteractionFunc` for NFC CCE NFC-only engagements, so that if the tag is lost
 *      mid-transaction, the NFC dialog stays open and automatically retries on the next tap.
 *    - **Outside** [NfcTagReader.scan] for all other engagement types, so the NFC dialog is dismissed immediately
 *      after the initial tap.
 *
 * To test all of these flows in `commonTest` without platform NFC or BLE hardware, this suite uses:
 * - [FakeNfcTagReader]: Simulates an [NfcTagReader] session that feeds a queue of [NfcIsoTag] taps into
 *   `tagInteractionFunc` while tracking whether the NFC scanning dialog (`isScanning`) is currently active.
 * - [FakeMdocTransport] & [FakeMdocTransportFactory]: Tracks `createTransport()`, `advertise()`, and `close()`
 *   lifecycle events on reader transports, while returning a real [NfcTransportMdocReader] when
 *   [MdocConnectionMethod.Nfc] is selected so `setTag()` can be verified.
 * - Loopback [NfcIsoTag] implementations backed by [MdocNfcEngagementHelper] (for NDEF Static and Negotiated
 *   Handover) and [MdocNfcCceEngagementHelper] (for NFC CCE Handover).
 */
class ScanMdocReaderTest {

    /**
     * Fake [MdocTransport] that records whether [advertise] and [close] were called.
     */
    private class FakeMdocTransport(
        override val role: MdocRole,
        override val connectionMethod: MdocConnectionMethod,
        override val connectionMethods: List<MdocConnectionMethod> = listOf(connectionMethod),
    ) : MdocTransport() {
        private val _state = MutableStateFlow(State.IDLE)
        override val state: StateFlow<State> = _state.asStateFlow()
        override val scanningTime: Duration? = null

        var advertised: Boolean = false
            private set
        var closed: Boolean = false
            private set

        override suspend fun advertise() {
            advertised = true
            _state.value = State.ADVERTISING
        }

        override suspend fun open(eSenderKeyBytes: ByteString) {
            _state.value = State.CONNECTED
        }

        override suspend fun sendMessage(message: ByteArray) {}

        override suspend fun waitForMessage(): ByteArray = byteArrayOf()

        override suspend fun close() {
            closed = true
            _state.value = State.CLOSED
        }
    }

    /**
     * Fake [MdocTransportFactory] that records every transport it creates.
     *
     * For [MdocConnectionMethod.Nfc], it creates a real [NfcTransportMdocReader] so that
     * [scanMdocReader]'s `if (transport is NfcTransportMdocReader) transport.setTag(tag)` branch is exercised.
     * For all other connection methods (such as [MdocConnectionMethod.Ble]), it creates a [FakeMdocTransport].
     */
    private class FakeMdocTransportFactory(
        private val onBeforeScanAssert: (() -> Unit)? = null
    ) : MdocTransportFactory {
        val createdTransports = mutableListOf<MdocTransport>()
        val createdFakeTransports = mutableListOf<FakeMdocTransport>()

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
            val result = mutableListOf<MdocTransport>()
            val consumedIndices = mutableSetOf<Int>()
            for ((index, cm) in connectionMethods.withIndex()) {
                if (index in consumedIndices) continue
                if (cm is MdocConnectionMethod.Nfc) {
                    val transport = NfcTransportMdocReader(role, options, cm)
                    createdTransports.add(transport)
                    result.add(transport)
                    continue
                }
                val partnerIndex = if (
                    role == MdocRole.MDOC_READER &&
                    cm is MdocConnectionMethod.Ble &&
                    cm.isMdocCentral &&
                    cm.uuid != null
                ) {
                    ((index + 1) until connectionMethods.size).firstOrNull { candidateIndex ->
                        if (candidateIndex in consumedIndices) return@firstOrNull false
                        val candidate = connectionMethods[candidateIndex] as? MdocConnectionMethod.Ble
                            ?: return@firstOrNull false
                        candidate.isMdocCentral &&
                            candidate.uuid == cm.uuid &&
                            candidate.isDirectL2cap != cm.isDirectL2cap
                    }
                } else {
                    null
                }
                val methodsForTransport = if (partnerIndex != null) {
                    consumedIndices.add(partnerIndex)
                    listOf(cm, connectionMethods[partnerIndex])
                } else {
                    listOf(cm)
                }
                val transport = FakeMdocTransport(
                    role = role,
                    connectionMethod = methodsForTransport.first(),
                    connectionMethods = methodsForTransport,
                )
                createdFakeTransports.add(transport)
                createdTransports.add(transport)
                result.add(transport)
            }
            return result
        }

        fun assertWarmedUpBeforeScan() {
            onBeforeScanAssert?.invoke()
        }
    }

    /**
     * Fake [NfcTagReader] that steps through [tags] in order, invoking `tagInteractionFunc` for each tag
     * until `tagInteractionFunc` returns a non-null result.
     *
     * If [throwPromptDismissed] is `true` (or if all queued [tags] return `null` from `tagInteractionFunc`),
     * [scan] throws [PromptDismissedException] to simulate the user dismissing the NFC scan dialog.
     */
    private class FakeNfcTagReader(
        private val tags: List<NfcIsoTag> = emptyList(),
        private val throwPromptDismissed: Boolean = false,
        private val onScanStarted: (() -> Unit)? = null,
    ) : NfcTagReader {
        var isScanning: Boolean = false
            private set
        var tagsPresentedCount: Int = 0
            private set
        var lastScanMessage: String? = null
            private set

        override val external: Boolean = false
        override val dialogAlwaysShown: Boolean = true

        override suspend fun <T : Any> scan(
            message: String?,
            tagInteractionFunc: suspend (tag: NfcIsoTag) -> T?,
            options: NfcScanOptions,
            context: CoroutineContext
        ): T {
            lastScanMessage = message
            onScanStarted?.invoke()
            if (throwPromptDismissed) {
                throw PromptDismissedException()
            }
            isScanning = true
            try {
                for (tag in tags) {
                    tagsPresentedCount += 1
                    val result = tagInteractionFunc(tag)
                    if (result != null) {
                        return result
                    }
                }
                throw PromptDismissedException()
            } finally {
                isScanning = false
            }
        }
    }

    /**
     * Loopback [NfcIsoTag] backed by [MdocNfcEngagementHelper] (for NDEF Static or Negotiated Handover).
     */
    private class NdefLoopbackIsoTag(
        private val engagementHelper: MdocNfcEngagementHelper,
        override val maxTransceiveLength: Int = 65536,
    ) : NfcIsoTag() {
        var closed: Boolean = false
            private set

        override suspend fun close() {
            closed = true
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            val response = if (command.ins == Nfc.INS_SELECT &&
                command.p1 == Nfc.INS_SELECT_P1_APPLICATION &&
                command.payload != Nfc.NDEF_APPLICATION_ID
            ) {
                ResponseApdu(status = Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            } else {
                engagementHelper.processApdu(command)
            }
            val encodedResponse = response.encode()
            check(encodedResponse.size <= maxTransceiveLength) {
                "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            return response
        }
    }

    /**
     * Loopback [NfcIsoTag] that emulates OS HCE AID routing across optional CCE and NDEF helpers,
     * recording every `SELECT APPLICATION` AID attempted by the reader.
     */
    private class AidRoutingLoopbackIsoTag(
        private val cceHelper: MdocNfcCceEngagementHelper? = null,
        private val ndefHelper: MdocNfcEngagementHelper? = null,
        override val maxTransceiveLength: Int = 65536,
    ) : NfcIsoTag() {
        val selectedAids = mutableListOf<ByteString>()
        private var activeAid: ByteString? = null
        var closed: Boolean = false
            private set

        override suspend fun close() {
            closed = true
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            val response = if (command.ins == Nfc.INS_SELECT && command.p1 == Nfc.INS_SELECT_P1_APPLICATION) {
                selectedAids.add(command.payload)
                when (command.payload) {
                    Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID -> if (cceHelper != null) {
                        activeAid = command.payload
                        cceHelper.processApdu(command)
                    } else {
                        activeAid = null
                        ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                    Nfc.NDEF_APPLICATION_ID -> if (ndefHelper != null) {
                        activeAid = command.payload
                        ndefHelper.processApdu(command)
                    } else {
                        activeAid = null
                        ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                    else -> {
                        activeAid = null
                        ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                }
            } else {
                when (activeAid) {
                    Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID -> cceHelper!!.processApdu(command)
                    Nfc.NDEF_APPLICATION_ID -> ndefHelper!!.processApdu(command)
                    else -> ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                }
            }
            val encodedResponse = response.encode()
            check(encodedResponse.size <= maxTransceiveLength) {
                "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            return response
        }
    }

    /**
     * Loopback [NfcIsoTag] backed by [MdocNfcCceEngagementHelper] (for NFC CCE Handover).
     *
     * @param failAfterHandoverWithTagLost if `true`, any `ENVELOPE` command after handover completion
     *   throws [NfcTagLostException] to simulate the user removing the phone prematurely during data transfer.
     */
    private class NfcCceLoopbackIsoTag(
        private val engagementHelper: MdocNfcCceEngagementHelper,
        private val failAfterHandoverWithTagLost: Boolean = false,
        override val maxTransceiveLength: Int = 65536,
    ) : NfcIsoTag() {
        var closed: Boolean = false
            private set
        private var envelopeCommandsSeen: Int = 0

        override suspend fun close() {
            closed = true
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            if (command.ins == Nfc.INS_ENVELOPE) {
                envelopeCommandsSeen += 1
                if (failAfterHandoverWithTagLost && envelopeCommandsSeen > 1) {
                    throw NfcTagLostException("Tag lost during NFC CCE data transfer")
                }
            }
            val response = engagementHelper.processApdu(command)
            val encodedResponse = response.encode()
            check(encodedResponse.size <= maxTransceiveLength) {
                "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            return response
        }
    }

    /**
     * Loopback [NfcIsoTag] that rejects all `SELECT APPLICATION` commands with `FILE_NOT_FOUND` (0x6A82),
     * simulating a non-mdoc NFC tag (such as a payment card or transit card) tapped by mistake.
     */
    private class NonMdocIsoTag : NfcIsoTag() {
        var closed: Boolean = false
            private set

        override val maxTransceiveLength: Int = 256

        override suspend fun close() {
            closed = true
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            return ResponseApdu(status = Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
        }
    }

    private fun createBleCentralClientMethod(uuid: UUID = UUID(1UL, 2UL)): MdocConnectionMethod.Ble.GattCentral =
        MdocConnectionMethod.Ble.GattCentral(uuid = uuid)

    private fun createBlePeripheralServerMethod(uuid: UUID? = UUID(1UL, 2UL)): MdocConnectionMethod.Ble.GattPeripheral =
        MdocConnectionMethod.Ble.GattPeripheral(uuid = uuid)

    private fun createNfcMethod(): MdocConnectionMethod.Nfc =
        MdocConnectionMethod.Nfc(
            commandDataFieldMaxLength = 0xffff,
            responseDataFieldMaxLength = 0x10000
        )

    @Test
    fun negotiatedHandoverReusesWarmedUpTransportAndClosesUnusedAndTag() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleCc = createBleCentralClientMethod(bleUuid)
        val blePs = createBlePeripheralServerMethod(bleUuid)
        val negotiatedMethods = listOf(bleCc, blePs)

        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _ -> },
            onError = { error -> fail("Unexpected engagement error: $error") },
            negotiatedHandoverPicker = { methods ->
                // Select the first method (bleCc)
                methods.first()
            }
        )
        val tag = NdefLoopbackIsoTag(engagementHelper)

        lateinit var factory: FakeMdocTransportFactory
        val reader = FakeNfcTagReader(
            tags = listOf(tag),
            onScanStarted = {
                // Verify both negotiated handover transports were created and advertised BEFORE scan() started
                assertEquals(2, factory.createdFakeTransports.size)
                assertTrue(factory.createdFakeTransports.all { it.advertised })
                assertTrue(factory.createdFakeTransports.none { it.closed })
            }
        )
        factory = FakeMdocTransportFactory()

        val result = reader.scanMdocReader(
            message = "Hold near mdoc",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { fail("selectConnectionMethod should not be called for single method") },
            negotiatedHandoverConnectionMethods = negotiatedMethods,
            context = coroutineContext
        )

        assertNotNull(result)
        assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, result.type)
        // Verify no extra transport was created after handover
        assertEquals(2, factory.createdFakeTransports.size)
        val warmedUpCc = factory.createdFakeTransports[0]
        val warmedUpPs = factory.createdFakeTransports[1]

        // The chosen transport (bleCc) is reused and remains open; the unused one (blePs) is closed
        assertSame(warmedUpCc, result.transport)
        assertFalse(warmedUpCc.closed)
        assertTrue(warmedUpPs.closed)
        // Because a BLE transport was chosen (not NfcTransportMdocReader), the NFC tag is closed
        assertTrue(tag.closed)
    }

    @Test
    fun staticHandoverSelectsNfcTransportSetsTagAndClosesWarmedUpTransports() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleCc = createBleCentralClientMethod(bleUuid)
        val blePs = createBlePeripheralServerMethod(bleUuid)
        val nfcMethod = createNfcMethod()
        val staticMethods = listOf(bleCc, blePs, nfcMethod)

        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _ -> },
            onError = { error -> fail("Unexpected engagement error: $error") },
            staticHandoverMethods = staticMethods
        )
        val tag = NdefLoopbackIsoTag(engagementHelper)
        val factory = FakeMdocTransportFactory()
        val reader = FakeNfcTagReader(tags = listOf(tag))

        var presentedMethods: List<MdocConnectionMethod>? = null
        val result = reader.scanMdocReader(
            message = "Hold near mdoc",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { methods ->
                presentedMethods = methods
                // Choose NFC data transfer
                methods.filterIsInstance<MdocConnectionMethod.Nfc>().first()
            },
            // Offer bleCc for negotiated handover so 1 warmed-up transport is created prior to scanning
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext
        )

        assertNotNull(result)
        assertEquals(MdocHandoverType.STATIC_HANDOVER, result.type)
        assertEquals(staticMethods, presentedMethods)

        // The warmed-up BLE transport went unused and must be closed
        assertEquals(1, factory.createdFakeTransports.size)
        assertTrue(factory.createdFakeTransports[0].closed)

        // The returned transport is the newly created NfcTransportMdocReader, and tag was passed to setTag()
        // rather than closed.
        val nfcTransport = assertIs<NfcTransportMdocReader>(result.transport)
        assertEquals(nfcMethod, nfcTransport.connectionMethod)
        assertFalse(tag.closed)
    }

    @Test
    fun staticHandoverContinuesPollingOnNonMdocTagOrNullSelection() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleCc = createBleCentralClientMethod(bleUuid)
        val blePs = createBlePeripheralServerMethod(bleUuid)
        val staticMethods = listOf(bleCc, blePs)
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)

        val nonMdocTag = NonMdocIsoTag()
        val staticTag1 = NdefLoopbackIsoTag(
            MdocNfcEngagementHelper(
                eDeviceKey = eDeviceKey.publicKey,
                onHandoverComplete = { _, _, _ -> },
                onError = { error -> fail("Unexpected engagement error: $error") },
                staticHandoverMethods = staticMethods
            )
        )
        val staticTag2 = NdefLoopbackIsoTag(
            MdocNfcEngagementHelper(
                eDeviceKey = eDeviceKey.publicKey,
                onHandoverComplete = { _, _, _ -> },
                onError = { error -> fail("Unexpected engagement error: $error") },
                staticHandoverMethods = staticMethods
            )
        )

        val factory = FakeMdocTransportFactory()
        val reader = FakeNfcTagReader(tags = listOf(nonMdocTag, staticTag1, staticTag2))

        var selectCalls = 0
        val result = reader.scanMdocReader(
            message = "Scan mdoc",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { methods ->
                selectCalls += 1
                if (selectCalls == 1) {
                    // Reject the first static tag by returning null; scanner should keep polling
                    null
                } else {
                    methods.last()
                }
            },
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext
        )

        assertNotNull(result)
        assertEquals(3, reader.tagsPresentedCount)
        assertEquals(2, selectCalls)
        assertEquals(blePs, result.transport.connectionMethod)
        assertTrue(staticTag2.closed)
        // Warmed-up bleCc transport was closed once staticTag2 succeeded with blePs
        assertTrue(factory.createdFakeTransports.first().closed)
    }

    @Test
    fun nfcCceHandoverWithBleWrapsWarmedUpTransportAndRunsOnHandoverOutsideScan() = runTest {
        val bleUuid = UUID(10UL, 20UL)
        val bleCc = createBleCentralClientMethod(bleUuid)
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)

        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("Unexpected engagement error: $error") },
            handoverPicker = { methods ->
                // Pick the BLE method offered by the reader
                methods.filterIsInstance<MdocConnectionMethod.Ble>().first()
            }
        )
        val tag = NfcCceLoopbackIsoTag(engagementHelper)
        val factory = FakeMdocTransportFactory()
        val reader = FakeNfcTagReader(tags = listOf(tag))

        var wasScanningDuringOnHandover: Boolean? = null
        val customResult = reader.scanMdocReader(
            message = "Hold near mdoc",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { fail("Single method should not invoke selectConnectionMethod") },
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext,
            onHandover = { scanResult ->
                wasScanningDuringOnHandover = reader.isScanning
                assertEquals(MdocHandoverType.CCE_HANDOVER, scanResult.type)
                assertNotNull(scanResult.eReaderKey)
                val cceTransport = assertIs<NfcCceTransportMdocReader>(scanResult.transport)
                assertEquals(bleCc, cceTransport.connectionMethod)
                "ble-cce-complete"
            }
        )

        assertEquals("ble-cce-complete", customResult)
        // For NFC CCE with BLE, the NFC scanning dialog is dismissed immediately after the first tap,
        // so onHandover runs AFTER scan() has finished (isScanning == false).
        assertEquals(false, wasScanningDuringOnHandover)
        // The warmed-up BLE transport was reused inside NfcCceTransportMdocReader, not closed
        assertEquals(1, factory.createdFakeTransports.size)
        assertFalse(factory.createdFakeTransports.first().closed)
    }

    @Test
    fun nfcCceNfcOnlyRetriesOnTagLostAndSucceedsOnSecondTap() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // Tap 1: Wallet engagement helper whose tag loses connection right after handover when the reader
        // sends the DeviceRequest ENVELOPE APDU
        val helperTap1 = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("Unexpected error on Tap 1: $error") },
            handoverPicker = { null }
        )
        val tagTap1 = NfcCceLoopbackIsoTag(
            engagementHelper = helperTap1,
            failAfterHandoverWithTagLost = true
        )

        // Tap 2: Wallet engagement helper wired to a real NfcCceTransportMdoc for end-to-end APDU exchange
        lateinit var mdocTransportTap2: NfcCceTransportMdoc
        lateinit var helperTap2: MdocNfcCceEngagementHelper
        helperTap2 = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = { message ->
                mdocTransportTap2.onMessageReceivedViaNfc(message)
            },
            onError = { error -> fail("Unexpected error on Tap 2: $error") },
            handoverPicker = { null }
        )
        mdocTransportTap2 = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                helperTap2.sendMessage(message)
                true
            }
        )
        mdocTransportTap2.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)
        val tagTap2 = NfcCceLoopbackIsoTag(helperTap2)

        val reader = FakeNfcTagReader(tags = listOf(tagTap1, tagTap2))
        var onHandoverAttempts = 0
        val scanningStatesDuringHandover = mutableListOf<Boolean>()
        val seenTransports = mutableListOf<MdocTransport>()

        val outcome = reader.scanMdocReader(
            message = "Keep holding phone near reader",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { methods -> methods.first() },
            negotiatedHandoverConnectionMethods = emptyList(),
            context = coroutineContext,
            onHandover = { scanResult ->
                onHandoverAttempts += 1
                scanningStatesDuringHandover.add(reader.isScanning)
                seenTransports.add(scanResult.transport)
                assertNull(scanResult.transport.connectionMethod)

                val request = Cbor.encode(
                    buildCborMap {
                        put("request", Bstr(ByteString(0x01, 0x02)))
                    }
                ).toByteArray()
                val response = Cbor.encode(
                    buildCborMap {
                        put("response", Bstr(ByteString(0x03, 0x04)))
                    }
                ).toByteArray()

                scanResult.transport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)
                if (onHandoverAttempts == 2) {
                    // Queue the mdoc's response before sending the ENVELOPE command on Tap 2
                    mdocTransportTap2.sendMessage(response)
                }
                scanResult.transport.sendMessage(request)
                // On Tap 1, waitForMessage() throws MdocTransportException caused by NfcTagLostException.
                // scanMdocReader() catches this via isTagLostOrTransportClosed(), closes Tap 1's transport,
                // and keeps scanning for Tap 2.
                val receivedResponse = scanResult.transport.waitForMessage()
                assertContentEquals(request, mdocTransportTap2.waitForMessage())
                assertContentEquals(response, receivedResponse)
                scanResult.transport.close()
                "nfccce-retry-succeeded"
            }
        )

        assertEquals("nfccce-retry-succeeded", outcome)
        assertEquals(2, onHandoverAttempts)
        assertEquals(2, reader.tagsPresentedCount)
        // For NFC CCE NFC-only, onHandover executes INSIDE the active scan loop on both taps
        assertEquals(listOf(true, true), scanningStatesDuringHandover)
        // Tap 1's transport failed with NfcTagLostException and its tag was closed when scanMdocReader cleaned up
        assertEquals(MdocTransport.State.FAILED, seenTransports[0].state.value)
        assertTrue(tagTap1.closed)
        // Tap 2's transport completed and was closed cleanly
        assertEquals(MdocTransport.State.CLOSED, seenTransports[1].state.value)
    }

    @Test
    fun nfcCceNfcOnlyRethrowsNonTransportExceptionAndClosesTransport() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val helper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("Unexpected engagement error: $error") },
            handoverPicker = { null }
        )
        val tag = NfcCceLoopbackIsoTag(helper)
        val reader = FakeNfcTagReader(tags = listOf(tag))

        val exception = assertFailsWith<IllegalArgumentException> {
            reader.scanMdocReader<String>(
                message = "Keep holding phone near reader",
                options = MdocTransportOptions(),
                handoverOptions = MdocReaderNfcHandoverOptions(),
                transportFactory = FakeMdocTransportFactory(),
                selectConnectionMethod = { methods -> methods.first() },
                negotiatedHandoverConnectionMethods = emptyList(),
                context = coroutineContext,
                onHandover = {
                    throw IllegalArgumentException("Invalid application parameter")
                }
            )
        }
        assertEquals("Invalid application parameter", exception.message)
        assertTrue(tag.closed)
    }

    @Test
    fun promptDismissedClosesWarmedUpTransportsAndReturnsNull() = runTest {
        val bleUuid = UUID(1UL, 2UL)
        val bleCc = createBleCentralClientMethod(bleUuid)
        val blePs = createBlePeripheralServerMethod(bleUuid)

        val factory = FakeMdocTransportFactory()
        val reader = FakeNfcTagReader(throwPromptDismissed = true)

        val result = reader.scanMdocReader(
            message = "Hold near mdoc",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { null },
            negotiatedHandoverConnectionMethods = listOf(bleCc, blePs),
            context = coroutineContext
        )

        assertNull(result)
        // Both warmed-up transports must be advertised before scan() and closed in the finally block
        assertEquals(2, factory.createdFakeTransports.size)
        assertTrue(factory.createdFakeTransports.all { it.advertised })
        assertTrue(factory.createdFakeTransports.all { it.closed })
    }

    @Test
    fun negotiatedHandoverPeripheralOfferWithoutUuidCreatesTransportAfterMdocSuppliesUuid() = runTest {
        val readerCentralUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val bleCc = createBleCentralClientMethod(readerCentralUuid)
        val blePsWithoutUuid = createBlePeripheralServerMethod(uuid = null)

        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _ -> },
            onError = { error -> fail("Unexpected engagement error: $error") },
            negotiatedHandoverPicker = { methods ->
                // Pick GattPeripheral (which has uuid == null from Hr; helper auto-generates UUID)
                methods.filterIsInstance<MdocConnectionMethod.Ble.GattPeripheral>().single()
            }
        )
        val tag = NdefLoopbackIsoTag(engagementHelper)

        lateinit var factory: FakeMdocTransportFactory
        val reader = FakeNfcTagReader(
            tags = listOf(tag),
            onScanStarted = {
                // Only bleCc was pre-created before scan(); blePsWithoutUuid waits for mdoc's UUID in Hs!
                assertEquals(1, factory.createdFakeTransports.size)
                assertTrue(factory.createdFakeTransports[0].advertised)
            }
        )
        factory = FakeMdocTransportFactory()

        val result = reader.scanMdocReader(
            message = "Hold near mdoc",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { fail("selectConnectionMethod should not be called") },
            negotiatedHandoverConnectionMethods = listOf(bleCc, blePsWithoutUuid),
            context = coroutineContext,
        )

        assertNotNull(result)
        assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, result.type)
        assertEquals(2, factory.createdFakeTransports.size)
        val warmedUpCc = factory.createdFakeTransports[0]
        val createdPs = factory.createdFakeTransports[1]
        assertTrue(warmedUpCc.closed)
        assertSame(createdPs, result.transport)
        assertFalse(createdPs.closed)
        val selectedBle = assertIs<MdocConnectionMethod.Ble.GattPeripheral>(createdPs.connectionMethod)
        assertNotNull(selectedBle.uuid)
    }

    @Test
    fun cceHandoverReusesDualModeWarmedUpCentralReaderTransportWhenSingleModeSelected() = runTest {
        val readerCentralUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val directL2capCentral = MdocConnectionMethod.Ble.DirectL2capCentral(
            uuid = readerCentralUuid,
            psm = 128,
        )
        val gattCentral = MdocConnectionMethod.Ble.GattCentral(
            uuid = readerCentralUuid,
        )

        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("Unexpected engagement error: $error") },
            handoverPicker = { methods ->
                // Mdoc sees 2 single-mode choices (DirectL2capCentral and GattCentral) and selects DirectL2capCentral
                assertEquals(2, methods.size)
                methods.filterIsInstance<MdocConnectionMethod.Ble.DirectL2capCentral>().single()
            }
        )
        val tag = NfcCceLoopbackIsoTag(engagementHelper)
        val factory = FakeMdocTransportFactory()
        val reader = FakeNfcTagReader(tags = listOf(tag))

        val customResult = reader.scanMdocReader(
            message = "Hold near mdoc",
            options = MdocTransportOptions(bleUseL2CAP = true),
            handoverOptions = MdocReaderNfcHandoverOptions(),
            transportFactory = factory,
            selectConnectionMethod = { fail("Single method should not invoke selectConnectionMethod") },
            negotiatedHandoverConnectionMethods = listOf(directL2capCentral, gattCentral),
            context = coroutineContext,
            onHandover = { scanResult ->
                assertEquals(MdocHandoverType.CCE_HANDOVER, scanResult.type)
                assertIs<NfcCceTransportMdocReader>(scanResult.transport)
                "reused-dual-central"
            }
        )

        assertEquals("reused-dual-central", customResult)
        // Verify the single warmed-up dual-mode central transport was reused rather than closed & recreated!
        assertEquals(1, factory.createdFakeTransports.size)
        assertFalse(factory.createdFakeTransports.single().closed)
    }

    @Test
    fun engagementTypeMatrix_prefersCceOrFallsBackOrRestrictsToSingleTechnology() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleCc = createBleCentralClientMethod(bleUuid)
        val nfcMethod = createNfcMethod()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

        fun makeCceHelper() = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = {},
            onError = { error -> fail("Unexpected CCE error: $error") },
            handoverPicker = { methods -> methods.firstOrNull() },
        )

        fun makeNdefNegotiatedHelper() = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKey,
            onHandoverComplete = { _, _, _ -> },
            onError = { error -> fail("Unexpected NDEF error: $error") },
            negotiatedHandoverPicker = { methods -> methods.first() },
        )

        // 1. Default handoverOptions (NFC_CCE_AND_NFC_CONNECTION_HANDOVER) on dual CCE+NDEF mdoc -> prefers CCE
        val dualTag1 = AidRoutingLoopbackIsoTag(
            cceHelper = makeCceHelper(),
            ndefHelper = makeNdefNegotiatedHelper(),
        )
        val res1 = FakeNfcTagReader(listOf(dualTag1)).scanMdocReader(
            message = null,
            options = MdocTransportOptions(),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { it.firstOrNull() },
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext,
        )
        assertNotNull(res1)
        assertEquals(MdocHandoverType.CCE_HANDOVER, res1.type)
        assertEquals(listOf(Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID), dualTag1.selectedAids)

        // 2. NFC_CCE_AND_NFC_CONNECTION_HANDOVER on NDEF-only mdoc -> tries CCE (6A82), falls back to NDEF
        val ndefOnlyTag = AidRoutingLoopbackIsoTag(
            cceHelper = null,
            ndefHelper = makeNdefNegotiatedHelper(),
        )
        val res2 = FakeNfcTagReader(listOf(ndefOnlyTag)).scanMdocReader(
            message = null,
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_AND_NFC_CONNECTION_HANDOVER
            ),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { it.firstOrNull() },
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext,
        )
        assertNotNull(res2)
        assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, res2.type)
        assertEquals(
            listOf(Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID, Nfc.NDEF_APPLICATION_ID),
            ndefOnlyTag.selectedAids
        )

        // 3. NFC_CCE_ONLY ignores NDEF-only tag (without touching NDEF AID), skips warming up NfcTransportMdocReader,
        // and succeeds when a CCE tag is tapped next
        val skippedNdefTag = AidRoutingLoopbackIsoTag(
            cceHelper = null,
            ndefHelper = makeNdefNegotiatedHelper(),
        )
        val cceOnlyTag = AidRoutingLoopbackIsoTag(
            cceHelper = makeCceHelper(),
            ndefHelper = null,
        )
        val cceOnlyFactory = FakeMdocTransportFactory()
        val cceOnlyReader = FakeNfcTagReader(listOf(skippedNdefTag, cceOnlyTag))
        val res3 = cceOnlyReader.scanMdocReader(
            message = null,
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_ONLY
            ),
            transportFactory = cceOnlyFactory,
            selectConnectionMethod = { it.firstOrNull() },
            negotiatedHandoverConnectionMethods = listOf(bleCc, nfcMethod),
            context = coroutineContext,
        )
        assertNotNull(res3)
        assertEquals(MdocHandoverType.CCE_HANDOVER, res3.type)
        assertEquals(2, cceOnlyReader.tagsPresentedCount)
        assertEquals(listOf(Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID), skippedNdefTag.selectedAids)
        assertEquals(listOf(Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID), cceOnlyTag.selectedAids)
        assertTrue(cceOnlyFactory.createdTransports.none { it is NfcTransportMdocReader })

        // 4. NFC_CONNECTION_HANDOVER_ONLY on dual CCE+NDEF mdoc -> skips CCE AID completely and uses NDEF
        val dualTag2 = AidRoutingLoopbackIsoTag(
            cceHelper = makeCceHelper(),
            ndefHelper = makeNdefNegotiatedHelper(),
        )
        val res4 = FakeNfcTagReader(listOf(dualTag2)).scanMdocReader(
            message = null,
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
            ),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { it.firstOrNull() },
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext,
        )
        assertNotNull(res4)
        assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, res4.type)
        assertEquals(listOf(Nfc.NDEF_APPLICATION_ID), dualTag2.selectedAids)
    }

    @Test
    fun cceEReaderKeyAndCurveAndReaderEngagementMerging() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleCc = createBleCentralClientMethod(bleUuid)
        val nfcMethod = createNfcMethod()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val p384ReaderKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val otherP384Key = Crypto.createEcPrivateKey(EcCurve.P384)

        // 1. Validation: readerEngagement.connectionMethods must be absent
        val reWithMethods = buildReaderEngagement(eReaderKey = p384ReaderKey.publicKey) {
            addConnectionMethod(bleCc)
        }
        assertFailsWith<IllegalArgumentException> {
            MdocReaderNfcHandoverOptions(
                cceEReaderKey = p384ReaderKey,
                readerEngagement = reWithMethods,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
                readerEngagement = reWithMethods,
            )
        }

        // 2. Validation: readerEngagement.eReaderKey requires matching cceEReaderKey when CCE is enabled
        val reWithKeyAndOtherInfo = buildReaderEngagement(eReaderKey = p384ReaderKey.publicKey) {
            addOtherInfo(3L, Tstr("rfu-val"))
            addOtherInfo(-7L, 42L.toDataItem())
        }
        assertFailsWith<IllegalArgumentException> {
            MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_ONLY,
                readerEngagement = reWithKeyAndOtherInfo,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_AND_NFC_CONNECTION_HANDOVER,
                cceEReaderKey = otherP384Key,
                readerEngagement = reWithKeyAndOtherInfo,
            )
        }
        // Allowed without cceEReaderKey when NFC_CONNECTION_HANDOVER_ONLY
        MdocReaderNfcHandoverOptions(
            engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
            readerEngagement = reWithKeyAndOtherInfo,
        )

        // 3. NFC CCE with BLE + Nfc offered and readerEngagement provided:
        //    Merges BLE secondary method into ReaderEngagement, strips Nfc, preserves eReaderKey & otherInfo
        val cceBleTag = AidRoutingLoopbackIsoTag(
            cceHelper = MdocNfcCceEngagementHelper(
                eDeviceKey = eDeviceKey,
                onHandoverComplete = { _, _, _, _ -> },
                onMessageReceived = {},
                onError = { error -> fail("Unexpected error: $error") },
                handoverPicker = { methods ->
                    assertEquals(listOf(bleCc), methods)
                    methods.single()
                },
            )
        )
        val cceBleResult = FakeNfcTagReader(listOf(cceBleTag)).scanMdocReader(
            message = null,
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_ONLY,
                cceEReaderKey = p384ReaderKey,
                readerEngagement = reWithKeyAndOtherInfo,
            ),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { it.firstOrNull() },
            negotiatedHandoverConnectionMethods = listOf(bleCc, nfcMethod),
            context = coroutineContext,
        )
        assertNotNull(cceBleResult)
        assertEquals(p384ReaderKey, cceBleResult.eReaderKey)
        val sentCceBleReItem = cceBleResult.handover.asArray[1].asTaggedEncodedCbor[0]
        val parsedCceBleRe = ReaderEngagement.fromDataItem(sentCceBleReItem, MdocEngagementType.CCE_REQUEST)
        assertEquals(p384ReaderKey.publicKey, parsedCceBleRe.eReaderKey)
        assertEquals(listOf(bleCc), parsedCceBleRe.connectionMethods)
        assertEquals(reWithKeyAndOtherInfo.otherInfo, parsedCceBleRe.otherInfo)

        // 4. NFC CCE NFC-only (only MdocConnectionMethod.Nfc passed -> stripped):
        //    DeviceRetrievalMethods (key 2) remains absent in wire ReaderEngagement while otherInfo is preserved;
        //    also tests readerEngagement without eReaderKey + cceEReaderKeyCurve = EcCurve.P384
        val reOnlyOtherInfo = buildReaderEngagement {
            addOtherInfo(-10L, Tstr("custom-ext"))
        }
        val cceNfcOnlyTag = AidRoutingLoopbackIsoTag(
            cceHelper = MdocNfcCceEngagementHelper(
                eDeviceKey = eDeviceKey,
                onHandoverComplete = { cm, _, _, _ -> assertNull(cm) },
                onMessageReceived = {},
                onError = { error -> fail("Unexpected error: $error") },
                handoverPicker = { methods ->
                    assertTrue(methods.isEmpty())
                    null
                },
            )
        )
        val cceNfcOnlyResult = mdocReaderNfcHandover(
            tag = cceNfcOnlyTag,
            negotiatedHandoverConnectionMethods = listOf(nfcMethod),
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_ONLY,
                cceEReaderKeyCurve = EcCurve.P384,
                readerEngagement = reOnlyOtherInfo,
            ),
        )
        assertNotNull(cceNfcOnlyResult)
        assertEquals(EcCurve.P384, cceNfcOnlyResult.eReaderKey?.curve)
        val sentCceNfcOnlyReItem = cceNfcOnlyResult.handover.asArray[1].asTaggedEncodedCbor[0]
        assertFalse(sentCceNfcOnlyReItem.hasKey(2))
        val parsedCceNfcOnlyRe = ReaderEngagement.fromDataItem(sentCceNfcOnlyReItem, MdocEngagementType.CCE_REQUEST)
        assertEquals(cceNfcOnlyResult.eReaderKey!!.publicKey, parsedCceNfcOnlyRe.eReaderKey)
        assertTrue(parsedCceNfcOnlyRe.connectionMethods.isEmpty())
        assertEquals(reOnlyOtherInfo.otherInfo, parsedCceNfcOnlyRe.otherInfo)

        // 5. NFC_CCE_AND_NFC_CONNECTION_HANDOVER fallback to NDEF Negotiated Handover with readerEngagement:
        //    "mdocreader" record has DeviceRetrievalMethods (key 2) absent and otherInfo preserved
        val ndefFallbackTag = AidRoutingLoopbackIsoTag(
            cceHelper = null,
            ndefHelper = MdocNfcEngagementHelper(
                eDeviceKey = eDeviceKey,
                onHandoverComplete = { _, _, _ -> },
                onError = { error -> fail("Unexpected NDEF error: $error") },
                negotiatedHandoverPicker = { methods -> methods.first() },
            )
        )
        val ndefFallbackResult = FakeNfcTagReader(listOf(ndefFallbackTag)).scanMdocReader(
            message = null,
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CCE_AND_NFC_CONNECTION_HANDOVER,
                cceEReaderKey = p384ReaderKey,
                readerEngagement = reWithKeyAndOtherInfo,
            ),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { it.firstOrNull() },
            negotiatedHandoverConnectionMethods = listOf(bleCc),
            context = coroutineContext,
        )
        assertNotNull(ndefFallbackResult)
        assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, ndefFallbackResult.type)
        val hrMessage = NdefMessage.fromEncoded(ndefFallbackResult.handover.asArray[1].asBstr.toByteArray())
        val mdocReaderRecord = hrMessage.records.single {
            it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_READER_ENGAGEMENT &&
                it.id.decodeToString() == "mdocreader"
        }
        val ndefReDataItem = Cbor.decode(mdocReaderRecord.payload)
        assertFalse(ndefReDataItem.hasKey(2))
        val parsedNdefRe = ReaderEngagement.fromDataItem(ndefReDataItem)
        assertEquals(p384ReaderKey.publicKey, parsedNdefRe.eReaderKey)
        assertTrue(parsedNdefRe.connectionMethods.isEmpty())
        assertEquals(reWithKeyAndOtherInfo.otherInfo, parsedNdefRe.otherInfo)
    }

    @Test
    fun nfcCceNfcOnlyRespectsSmallMaxTransceiveLength() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)

        lateinit var mdocTransport: NfcCceTransportMdoc
        lateinit var engagementHelper: MdocNfcCceEngagementHelper
        engagementHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { _, _, _, _ -> },
            onMessageReceived = { message ->
                mdocTransport.onMessageReceivedViaNfc(message)
            },
            onError = { error -> fail("Unexpected engagement error: $error") },
            handoverPicker = { null },
        )
        mdocTransport = NfcCceTransportMdoc(
            sendMessageViaNfc = { message ->
                engagementHelper.sendMessage(message)
                true
            }
        )
        mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)

        val tag = NfcCceLoopbackIsoTag(
            engagementHelper = engagementHelper,
            maxTransceiveLength = 100,
        )
        val reader = FakeNfcTagReader(tags = listOf(tag))

        val outcome = reader.scanMdocReader(
            message = "Keep holding phone near reader",
            options = MdocTransportOptions(),
            handoverOptions = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey),
            transportFactory = FakeMdocTransportFactory(),
            selectConnectionMethod = { methods -> methods.first() },
            negotiatedHandoverConnectionMethods = emptyList(),
            context = coroutineContext,
            onHandover = { scanResult ->
                val request = Cbor.encode(
                    buildCborMap {
                        put("request", Bstr(ByteString(ByteArray(250) { (it and 0xff).toByte() })))
                    }
                ).toByteArray()
                val response = Cbor.encode(
                    buildCborMap {
                        put("response", Bstr(ByteString(ByteArray(320) { ((it * 3) and 0xff).toByte() })))
                    }
                ).toByteArray()
                scanResult.transport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)
                mdocTransport.sendMessage(response)
                scanResult.transport.sendMessage(request)
                assertContentEquals(request, mdocTransport.waitForMessage())
                assertContentEquals(response, scanResult.transport.waitForMessage())
                scanResult.transport.close()
                assertEquals(MdocTransport.State.CLOSED, scanResult.transport.state.value)
                "cce-small-tag-ok"
            }
        )
        assertEquals("cce-small-tag-ok", outcome)
        mdocTransport.close()
    }

    @Test
    fun nfcCceExtendedLengthBoundaryAt300Bytes() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val maxTransceiveLen = 300

        // Target DO'53' encapsulated sizes covering exact single-chunk and multi-chunk 9-byte boundaries:
        // 291 (+9=300), 292 (chunks 291+1), 294 (previously overflowed -6), 300, and 582 (2*291).
        for (targetDo53Size in listOf(291, 292, 294, 300, 582)) {
            lateinit var mdocTransport: NfcCceTransportMdoc
            lateinit var engagementHelper: MdocNfcCceEngagementHelper
            engagementHelper = MdocNfcCceEngagementHelper(
                eDeviceKey = eDeviceKey.publicKey,
                onHandoverComplete = { _, _, _, _ -> },
                onMessageReceived = { message ->
                    mdocTransport.onMessageReceivedViaNfc(message)
                },
                onError = { error -> fail("Unexpected engagement error at size=$targetDo53Size: $error") },
                handoverPicker = { null },
            )
            mdocTransport = NfcCceTransportMdoc(
                sendMessageViaNfc = { message ->
                    engagementHelper.sendMessage(message)
                    true
                }
            )
            mdocTransport.open(buildDeviceEngagement(eDeviceKey.publicKey) {}.eDeviceKeyBytes)

            val tag = NfcCceLoopbackIsoTag(
                engagementHelper = engagementHelper,
                maxTransceiveLength = maxTransceiveLen,
            )
            val reader = FakeNfcTagReader(tags = listOf(tag))

            // DO'53' header is 4 bytes (0x53 0x82 len_hi len_lo) for payloads in 256..65535.
            val request = ByteArray(targetDo53Size - 4) { (it and 0xff).toByte() }
            assertEquals(targetDo53Size, encapsulateInDo53(ByteString(request)).size)
            val response = ByteArray(targetDo53Size - 4) { ((it + 1) and 0xff).toByte() }

            val ok = reader.scanMdocReader(
                message = null,
                options = MdocTransportOptions(),
                handoverOptions = MdocReaderNfcHandoverOptions(cceEReaderKey = eReaderKey),
                transportFactory = FakeMdocTransportFactory(),
                selectConnectionMethod = { methods -> methods.first() },
                negotiatedHandoverConnectionMethods = emptyList(),
                context = coroutineContext,
                onHandover = { scanResult ->
                    scanResult.transport.open(buildDeviceEngagement(eReaderKey.publicKey) {}.eDeviceKeyBytes)
                    mdocTransport.sendMessage(response)
                    scanResult.transport.sendMessage(request)
                    assertContentEquals(request, mdocTransport.waitForMessage())
                    assertContentEquals(response, scanResult.transport.waitForMessage())
                    scanResult.transport.close()
                    true
                }
            )
            assertEquals(true, ok)
            mdocTransport.close()
        }
    }
}
