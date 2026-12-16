package org.multipaz.mdoc.nfc

import org.multipaz.cbor.Bstr
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocNfcHandoverType
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.nfc.AlternativeCarrierRecord
import org.multipaz.nfc.CollisionResolutionRecord
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.HandoverRequestRecord
import org.multipaz.nfc.NdefMessage
import org.multipaz.nfc.NdefRecord
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcCommandFailedException
import org.multipaz.nfc.NfcIsoTag
import org.multipaz.nfc.ResponseApdu
import org.multipaz.nfc.ServiceParameterRecord
import org.multipaz.nfc.ServiceSelectRecord
import org.multipaz.util.UUID
import org.multipaz.util.fromHex
import org.multipaz.util.getUInt16
import org.multipaz.util.putUInt16
import org.multipaz.util.toHex
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Unit tests for [MdocNfcEngagementHelper] (wallet-side NDEF engagement) and [mdocReaderNfcHandover]
 * (reader-side NDEF handover) according to ISO/IEC 18013-5:2021.
 *
 * ### How ISO 18013-5 NDEF Engagement is structured and tested here
 * In ISO/IEC 18013-5:2021, NFC engagement emulates an NFC Forum Type 4 Tag (AID `D2760000850101`)
 * exposing a Capability Container (`E103`) and an NDEF file (`E104`):
 * 1. **Static Handover**:
 *    - The Capability Container marks the NDEF file as read-only (`0xFF`).
 *    - When the reader reads `E104`, [MdocNfcEngagementHelper] returns a `Handover Select` (`Hs`)
 *      NDEF message containing the `mdoc` `DeviceEngagement` record and carrier configuration records
 *      (BLE OOB and/or NFC data transfer) for all `staticHandoverMethods`.
 *    - The reader parses the `Hs` message and selects one of the offered connection methods.
 * 2. **Negotiated Handover**:
 *    - The Capability Container marks the NDEF file as read/write (`0x00`), and the initial NDEF file
 *      contains a Tag NDEF Exchange Protocol (TNEP) `Service Parameter` (`Tp`) record for
 *      `urn:nfc:sn:handover`.
 *    - The reader writes a TNEP `Service Select` (`Ts`) record via `UPDATE BINARY` and reads back a
 *      `TNEP Status` (`Te`) record (`status = 0x00`).
 *    - The reader writes a `Handover Request` (`Hr`) NDEF message containing its `ReaderEngagement`
 *      and offered connection methods (e.g. BLE Central Client Mode with optional L2CAP PSM, BLE
 *      Peripheral Server Mode, NFC data transfer).
 *    - [MdocNfcEngagementHelper] invokes `negotiatedHandoverPicker` to pick a single connection method,
 *      builds `DeviceEngagement` (omitting the BLE UUID in the NDEF record since it was already
 *      provided by the reader's `Hr` message, while [mdocReaderNfcHandover] supplements the reader's
 *      UUID back onto the returned [MdocConnectionMethod.Ble]), and returns the `Handover Select` (`Hs`)
 *      message for the reader to read via `READ BINARY`.
 *
 * ### Test doubles used in this file
 * - [LoopbackIsoTag]: In-memory [NfcIsoTag] that routes every [CommandApdu] from [mdocReaderNfcHandover]
 *   directly into [MdocNfcEngagementHelper.processApdu] and records the full command/response APDU
 *   transcript for byte-for-byte verification against expected ISO 7816-4 / Type 4 Tag flows.
 */
class MdocNfcEngagementHelperTest {

    /**
     * In-memory [NfcIsoTag] that forwards [transceive] calls to [MdocNfcEngagementHelper.processApdu]
     * and records a complete APDU transcript.
     */
    class LoopbackIsoTag(
        val engagementHelper: MdocNfcEngagementHelper,
        override val maxTransceiveLength: Int = 65536,
        private val overrideCcMle: Int? = null,
        private val overrideCcMlc: Int? = null,
    ): NfcIsoTag() {
        val transcript = StringBuilder()
        val commands = mutableListOf<CommandApdu>()
        private var lastSelectedFileId: Int = 0

        override suspend fun close() {
            transcript.appendLine("close")
        }

        override suspend fun updateDialogMessage(message: String) {}

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "Command APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            commands.add(command)
            if (command.ins == Nfc.INS_SELECT && command.p1 == Nfc.INS_SELECT_P1_FILE) {
                lastSelectedFileId = command.payload.getUInt16(0).toInt()
            }
            transcript.appendLine("${command}")
            var response = engagementHelper.processApdu(command)
            if (command.ins == Nfc.INS_READ_BINARY &&
                lastSelectedFileId == Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID &&
                response.status == Nfc.RESPONSE_STATUS_SUCCESS &&
                response.payload.size == 15 &&
                (overrideCcMle != null || overrideCcMlc != null)
            ) {
                val ccBytes = response.payload.toByteArray()
                if (overrideCcMle != null) {
                    ccBytes.putUInt16(3, overrideCcMle.toUInt())
                }
                if (overrideCcMlc != null) {
                    ccBytes.putUInt16(5, overrideCcMlc.toUInt())
                }
                response = ResponseApdu(response.status, ByteString(ccBytes))
            }
            val encodedResponse = response.encode()
            check(encodedResponse.size <= maxTransceiveLength) {
                "Response APDU is ${encodedResponse.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            transcript.appendLine("${response}")
            return response
        }
    }

    private fun getConnectionMethods(): List<MdocConnectionMethod> {
        // Include all ConnectionMethods that can exist in OOB data. Use static identifiers
        // to ensure we get the same transcripts every time.
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        return listOf(
            MdocConnectionMethod.Ble.GattCentral(
                uuid = bleUuid
            ),
            MdocConnectionMethod.Ble.GattPeripheral(
                uuid = bleUuid
            ),
            MdocConnectionMethod.Nfc(
                commandDataFieldMaxLength = 0xffff,
                responseDataFieldMaxLength = 0x10000
            )
        )
    }

    private fun getEDeviceKeyPub(): EcPublicKey {
        // Use static key to ensure we get the same transcripts every time.
        return EcPublicKeyDoubleCoordinate(
            curve = EcCurve.P256,
            x = ByteString("7104f7e2c2e95ca76482c0c963d454b7e5d053c5b59ce89d00ff7c7d7ab6ff7d".fromHex()),
            y = ByteString("f442821292c2453ec67c75233ea56e1734c211ae26b259fdf232b5b3d82b1ba2".fromHex())
        )
    }

    /**
     * Verifies end-to-end NFC Static Handover between [mdocReaderNfcHandover] and
     * [MdocNfcEngagementHelper] offering BLE Central Client Mode, BLE Peripheral Server Mode, and NFC
     * data transfer, checking both the disambiguated connection methods and the exact Type 4 Tag APDU
     * transcript (`SELECT AID` -> `SELECT CC` -> `READ BINARY CC` -> `SELECT NDEF` -> `READ BINARY NDEF`).
     */
    @Test
    fun testStaticHandover() = runTest {
        val staticHandoverConnectionMethods = getConnectionMethods()

        val eDeviceKeyPub = getEDeviceKeyPub()
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover ->
                assertEquals(staticHandoverConnectionMethods, connectionMethods)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            staticHandoverMethods = staticHandoverConnectionMethods,
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = getConnectionMethods(),
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
            ),
        )
        assertNotNull(handoverResult)
        assertEquals(staticHandoverConnectionMethods, handoverResult.connectionMethods)

        assertEquals(
            """
                CommandApdu(cla=0, ins=164, p1=4, p2=0, payload=ByteString(size=7 hex=d2760000850101), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=164, p1=0, p2=12, payload=ByteString(size=2 hex=e103), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=176, p1=0, p2=0, payload=ByteString(size=0), le=15)
                ResponseApdu(status=36864, payload=ByteString(size=15 hex=000f207fff7fff0406e1047fff00ff))
                CommandApdu(cla=0, ins=164, p1=0, p2=12, payload=ByteString(size=2 hex=e104), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=176, p1=0, p2=0, payload=ByteString(size=0), le=2)
                ResponseApdu(status=36864, payload=ByteString(size=2 hex=0106))
                CommandApdu(cla=0, ins=176, p1=0, p2=2, payload=ByteString(size=0), le=262)
                ResponseApdu(status=36864, payload=ByteString(size=262 hex=91021f487315910209616301013001046d646f6351020b616301036e666301046d646f631c1e600469736f2e6f72673a31383031333a646576696365656e676167656d656e746d646f63a40063312e31018201d818584ba4010220012158207104f7e2c2e95ca76482c0c963d454b7e5d053c5b59ce89d00ff7c7d7ab6ff7d225820f442821292c2453ec67c75233ea56e1734c211ae26b259fdf232b5b3d82b1ba2058006a203f504f51a2015016170706c69636174696f6e2f766e642e626c7565746f6f74682e6c652e6f6f6230021c031107b66eef55ee782ea2514bb6a1c42ad5b35c110a0369736f2e6f72673a31383031333a6e66636e6663010301ffff0402010000))
            """.trimIndent().trim(),
            tag.transcript.toString().trim()
        )
    }

    /**
     * Verifies end-to-end NFC Negotiated Handover between [mdocReaderNfcHandover] and
     * [MdocNfcEngagementHelper], checking the full TNEP service selection (`Tp` -> `Ts` -> `Te`) and
     * handover (`Hr` -> `Hs`) APDU transcript as well as BLE UUID supplementation on the reader side.
     */
    @Test
    fun testNegotiatedHandover() = runTest {
        val negotiatedHandoverConnectionMethods = getConnectionMethods()

        val eDeviceKeyPub = getEDeviceKeyPub()
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover ->
                assertEquals(1, connectionMethods.size)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            negotiatedHandoverPicker = { methods -> methods.first() }
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = negotiatedHandoverConnectionMethods,
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
                random = Random(42),
            ),
        )
        assertNotNull(handoverResult)
        assertEquals(1, handoverResult.connectionMethods.size)
        assertEquals(
            negotiatedHandoverConnectionMethods.first(),
            handoverResult.connectionMethods.first()
        )

        assertEquals(
            """
                CommandApdu(cla=0, ins=164, p1=4, p2=0, payload=ByteString(size=7 hex=d2760000850101), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=164, p1=0, p2=12, payload=ByteString(size=2 hex=e103), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=176, p1=0, p2=0, payload=ByteString(size=0), le=15)
                ResponseApdu(status=36864, payload=ByteString(size=15 hex=000f207fff7fff0406e1047fff0000))
                CommandApdu(cla=0, ins=164, p1=0, p2=12, payload=ByteString(size=2 hex=e104), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=176, p1=0, p2=0, payload=ByteString(size=0), le=2)
                ResponseApdu(status=36864, payload=ByteString(size=2 hex=001f))
                CommandApdu(cla=0, ins=176, p1=0, p2=2, payload=ByteString(size=0), le=31)
                ResponseApdu(status=36864, payload=ByteString(size=31 hex=d1021a5470101375726e3a6e66633a736e3a68616e646f76657200000fffff))
                CommandApdu(cla=0, ins=214, p1=0, p2=0, payload=ByteString(size=27 hex=0019d1021454731375726e3a6e66633a736e3a68616e646f766572), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=176, p1=0, p2=0, payload=ByteString(size=0), le=2)
                ResponseApdu(status=36864, payload=ByteString(size=2 hex=0006))
                CommandApdu(cla=0, ins=176, p1=0, p2=2, payload=ByteString(size=0), le=6)
                ResponseApdu(status=36864, payload=ByteString(size=6 hex=d10201546500))
                CommandApdu(cla=0, ins=214, p1=0, p2=0, payload=ByteString(size=118 hex=007491021c487215910202637239ef110204616301013000510206616301036e6663001a2015016170706c69636174696f6e2f766e642e626c7565746f6f74682e6c652e6f6f6230021c021107b66eef55ee782ea2514bb6a1c42ad5b35c11010369736f2e6f72673a31383031333a6e66636e666301), le=0)
                ResponseApdu(status=36864, payload=ByteString(size=0))
                CommandApdu(cla=0, ins=176, p1=0, p2=0, payload=ByteString(size=0), le=2)
                ResponseApdu(status=36864, payload=ByteString(size=2 hex=00c2))
                CommandApdu(cla=0, ins=176, p1=0, p2=2, payload=ByteString(size=0), le=194)
                ResponseApdu(status=36864, payload=ByteString(size=194 hex=91020f487315d10209616301013001046d646f631c1e600469736f2e6f72673a31383031333a646576696365656e676167656d656e746d646f63a40063312e31018201d818584ba4010220012158207104f7e2c2e95ca76482c0c963d454b7e5d053c5b59ce89d00ff7c7d7ab6ff7d225820f442821292c2453ec67c75233ea56e1734c211ae26b259fdf232b5b3d82b1ba2058006a203f504f55a2003016170706c69636174696f6e2f766e642e626c7565746f6f74682e6c652e6f6f6230021c01))
            """.trimIndent().trim(),
            tag.transcript.toString().trim()
        )
    }

    /**
     * Verifies that when [MdocConnectionMethod.Ble] entries for BLE Central Client Mode and BLE
     * Peripheral Server Mode have different UUIDs (which cannot be combined into a single BLE OOB NDEF
     * carrier configuration record), [MdocNfcEngagementHelper] reports the error via `onError` and
     * responds with `6F00` during Static Handover.
     */
    @Test
    fun testStaticBleDifferentUUIDs() = runTest {
        val bleUuid1 = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleUuid2 = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb7")
        val staticHandoverConnectionMethods = listOf(
            MdocConnectionMethod.Ble.GattCentral(uuid = bleUuid1),
            MdocConnectionMethod.Ble.GattPeripheral(uuid = bleUuid2),
        )

        var errorFromEngagementHelper: Throwable? = null
        val eDeviceKeyPub = getEDeviceKeyPub()
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover ->
                assertEquals(staticHandoverConnectionMethods, connectionMethods)
            },
            onError = { error ->
                errorFromEngagementHelper = error
            },
            staticHandoverMethods = staticHandoverConnectionMethods,
        )

        val e = assertFailsWith<NfcCommandFailedException> {
            val tag = LoopbackIsoTag(engagementHelper)
            val result = mdocReaderNfcHandover(
                tag = tag,
                negotiatedHandoverConnectionMethods = staticHandoverConnectionMethods,
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
                ),
            )
        }
        assertEquals("Error selecting file, status 6f00", e.message)

        assertNotNull(errorFromEngagementHelper)
        assertEquals("Error processing APDU: UUIDs for both BLE modes are not the same", errorFromEngagementHelper.message)
    }

    /**
     * Verifies that [mdocReaderNfcHandover] throws [IllegalArgumentException] when asked to encode
     * Negotiated Handover BLE connection methods whose Central Mode and Peripheral Mode UUIDs are both
     * non-null and do not match.
     */
    @Test
    fun testNegotiatedBleDifferentUUIDs() = runTest {
        val bleUuid1 = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val bleUuid2 = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb7")
        val connectionMethods = listOf(
            MdocConnectionMethod.Ble.GattCentral(uuid = bleUuid1),
            MdocConnectionMethod.Ble.GattPeripheral(uuid = bleUuid2),
        )

        val eDeviceKeyPub = getEDeviceKeyPub()
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover ->
                assertEquals(1, connectionMethods.size)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            negotiatedHandoverPicker = { methods -> methods.first() }
        )

        // This should throw b/c the UUIDs are different..
        val tag = LoopbackIsoTag(engagementHelper)
        val e = assertFailsWith(IllegalArgumentException::class) {
            mdocReaderNfcHandover(
                tag = tag,
                negotiatedHandoverConnectionMethods = connectionMethods,
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
                ),
            )
        }
        assertEquals("UUIDs for both BLE modes are not the same", e.message)
    }

    /**
     * Verifies that an L2CAP PSM (`psm`) advertised by the mdoc in BLE Direct L2CAP
     * Peripheral Mode (`ChBleOptions`) is preserved across NFC Static Handover.
     */
    @Test
    fun testStaticHandoverBlePsm() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")

        val bleL2capPs = MdocConnectionMethod.Ble.DirectL2capPeripheral(
            uuid = bleUuid,
            psm = 192,
        )
        val bleCc = MdocConnectionMethod.Ble.GattCentral(
            uuid = bleUuid,
        )
        val blePs = MdocConnectionMethod.Ble.GattPeripheral(
            uuid = bleUuid,
        )
        val methods = listOf(bleL2capPs, bleCc, blePs)

        val eDeviceKeyPub = getEDeviceKeyPub()
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover ->
                assertEquals(methods, connectionMethods)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            staticHandoverMethods = methods,
        )

        val tag = LoopbackIsoTag(engagementHelper)
        val handoverResult = mdocReaderNfcHandover(
            tag = tag,
            negotiatedHandoverConnectionMethods = getConnectionMethods(),
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
            ),
        )
        assertNotNull(handoverResult)
        assertEquals(methods, handoverResult.connectionMethods)
    }

    /**
     * Verifies ISO/IEC 18013-5 Second Edition `ChBleOptions` (`iso.org:18013:chbleoptions`) during
     * NFC Negotiated Handover:
     * 1. Reader offers `DirectL2capCentral` (`psm = 192`), `GattCentral`, `DirectL2capPeripheral`, and `GattPeripheral`.
     * 2. When mdoc selects `DirectL2capCentral`, `Hs` carries `ChBleOptions {1: false, 2: true}` and the
     *    reader supplements `uuid` and `psm = 192`.
     * 3. When mdoc selects `GattCentral`, `Hs` carries `ChBleOptions {1: true, 2: false}` (since `Hr`
     *    included `ChBleOptions`) and the reader returns `GattCentral` without a PSM.
     * 4. When mdoc selects `DirectL2capPeripheral` and provides its own `uuid` and `psm = 129`,
     *    `Hs` carries `0x07` UUID + `ChBleOptions {0: 129, 1: false, 2: true}` and the reader receives
     *    `DirectL2capPeripheral` with `mdocUuid` and `psm = 129`.
     * 5. Also verifies optional `ReaderEngagement` (`"mdocreader"`) inclusion in `Hr` when configured on
     *    [MdocReaderNfcHandoverOptions].
     */
    @Test
    fun testNegotiatedHandoverBlePsm() = runTest {
        val bleUuid = UUID.fromString("b3d52ac4-a1b6-4b51-a22e-78ee55ef6eb6")
        val mdocUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")

        val bleL2capCc = MdocConnectionMethod.Ble.DirectL2capCentral(
            uuid = bleUuid,
            psm = 192,
        )
        val bleCc = MdocConnectionMethod.Ble.GattCentral(
            uuid = bleUuid,
        )
        val bleL2capPs = MdocConnectionMethod.Ble.DirectL2capPeripheral()
        val blePs = MdocConnectionMethod.Ble.GattPeripheral()
        val readerOffered = listOf(bleL2capCc, bleCc, bleL2capPs, blePs)

        val eDeviceKeyPub = getEDeviceKeyPub()
        // 1. Mdoc selects DirectL2capCentral (first choice)
        val engagementHelper1 = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, _, _ ->
                assertEquals(1, connectionMethods.size)
            },
            onError = { error -> fail("onError should not be called with $error") },
            negotiatedHandoverPicker = { methods ->
                assertEquals(4, methods.size)
                methods.first()
            }
        )
        val tag1 = LoopbackIsoTag(engagementHelper1)
        val handoverResult1 = mdocReaderNfcHandover(
            tag = tag1,
            negotiatedHandoverConnectionMethods = readerOffered,
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
            ),
        )
        assertNotNull(handoverResult1)
        assertEquals(listOf(bleL2capCc), handoverResult1.connectionMethods)

        // 2. Mdoc selects GattCentral -> no PSM on returned method!
        val engagementHelper2 = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, _, _ ->
                assertEquals(1, connectionMethods.size)
            },
            onError = { error -> fail("onError should not be called with $error") },
            negotiatedHandoverPicker = { methods ->
                methods.filterIsInstance<MdocConnectionMethod.Ble.GattCentral>().single()
            }
        )
        val tag2 = LoopbackIsoTag(engagementHelper2)
        val handoverResult2 = mdocReaderNfcHandover(
            tag = tag2,
            negotiatedHandoverConnectionMethods = readerOffered,
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
            ),
        )
        assertNotNull(handoverResult2)
        assertEquals(listOf(bleCc), handoverResult2.connectionMethods)

        // 3. Mdoc selects DirectL2capPeripheral and supplies mdocUuid + psm 129, AND reader includes ReaderEngagement ("mdocreader")
        val readerEngagement = buildReaderEngagement(eReaderKey = eDeviceKeyPub) {}
        val engagementHelper3 = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { connectionMethods, _, handover ->
                assertEquals(1, connectionMethods.size)
                val hrBytes = handover.asArray[1].asBstr
                val hrMessage = NdefMessage.fromEncoded(hrBytes.toByteArray())
                assertTrue(
                    hrMessage.records.any {
                        it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_READER_ENGAGEMENT &&
                            it.id.decodeToString() == "mdocreader"
                    }
                )
                val hrRecord = HandoverRequestRecord.fromNdefRecord(hrMessage.records.first())
                assertNotNull(hrRecord)
            },
            onError = { error -> fail("onError should not be called with $error") },
            negotiatedHandoverPicker = { methods ->
                assertTrue(methods.any { it is MdocConnectionMethod.Ble.DirectL2capPeripheral })
                MdocConnectionMethod.Ble.DirectL2capPeripheral(uuid = mdocUuid, psm = 129)
            }
        )
        val tag3 = LoopbackIsoTag(engagementHelper3)
        val handoverResult3 = mdocReaderNfcHandover(
            tag = tag3,
            negotiatedHandoverConnectionMethods = readerOffered,
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
                readerEngagement = readerEngagement,
            ),
        )
        assertNotNull(handoverResult3)
        assertEquals(
            listOf(
                MdocConnectionMethod.Ble.DirectL2capPeripheral(
                    uuid = mdocUuid,
                    psm = 129,
                )
            ),
            handoverResult3.connectionMethods
        )
    }

    private suspend fun testNfcEngagementHelper(
        testBlock: suspend (tag: NfcIsoTag) -> Unit
    ): Pair<Boolean, Throwable?> {
        var handoverSuccess = false
        var handoverError: Throwable? = null
        val helper = MdocNfcEngagementHelper(
            eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover -> handoverSuccess = true },
            onError = { error -> handoverError = error },
            staticHandoverMethods = getConnectionMethods(),
        )
        testBlock(LoopbackIsoTag(helper))
        return Pair(handoverSuccess, handoverError)
    }

    /**
     * Verifies that selecting an application ID other than [Nfc.NDEF_APPLICATION_ID] fails with
     * [NfcCommandFailedException] (`6A82`) and invokes `onError` on [MdocNfcEngagementHelper].
     */
    @Test
    fun testWrongApplicationIdSelected() = runTest {
        var (handoverSuccess, handoverError) = testNfcEngagementHelper { tag ->
            // Off by one from the NDEF AID
            assertFailsWith(NfcCommandFailedException::class) {
                tag.selectApplication(ByteString("D2760000850102".fromHex()))
            }
        }
        assertFalse(handoverSuccess)
        assertNotNull(handoverError)
        assertEquals(
            "SelectApplication: Expected NDEF AID but got d2760000850102",
            handoverError.message
        )
    }

    /**
     * Verifies that attempting to `SELECT FILE` before `SELECT APPLICATION` (`D2760000850101`) fails
     * and invokes `onError` on [MdocNfcEngagementHelper].
     */
    @Test
    fun testFiledIdBeforeApplicationSelectSelected() = runTest {
        var (handoverSuccess, handoverError) = testNfcEngagementHelper { tag ->
            // Fails because application is not yet selected
            assertFailsWith(NfcCommandFailedException::class) {
                tag.selectFile(Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID)
            }
        }
        assertFalse(handoverSuccess)
        assertNotNull(handoverError)
        assertEquals(
            "Error processing APDU: NDEF application not yet selected",
            handoverError.message
        )
    }

    /**
     * Verifies that selecting an unknown file ID (neither Capability Container `E103` nor NDEF file
     * `E104`) fails with `6A82` and invokes `onError` on [MdocNfcEngagementHelper].
     */
    @Test
    fun testUnexpectedFileIdSelected() = runTest {
        var (handoverSuccess, handoverError) = testNfcEngagementHelper { tag ->
            tag.selectApplication(Nfc.NDEF_APPLICATION_ID)
            // Fails because the FileID is unknown
            assertFailsWith(NfcCommandFailedException::class) {
                tag.selectFile(42)
            }
        }
        assertFalse(handoverSuccess)
        assertNotNull(handoverError)
        assertEquals(
            "SelectFile: Unexpected File ID 42",
            handoverError.message
        )
    }

    // TODO: add more tests to exercise implementation of READ_BINARY and UPDATE_BINARY

    /**
     * Verifies constructor precondition checks on [MdocNfcEngagementHelper] (requiring either
     * `staticHandoverMethods` or `negotiatedHandoverPicker`, prohibiting both simultaneously, and
     * requiring `staticHandoverMethods` to be non-empty when specified).
     */
    @Test
    fun testConstructor() = runTest {
        assertFailsWith(
            IllegalStateException::class,
            "Must use either static or negotiated handover, none are selected"
        ) {
            MdocNfcEngagementHelper(
                eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
                onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover -> },
                onError = { error -> }
            )
        }

        assertFailsWith(
            IllegalStateException::class,
            "Can't use both static and negotiated handover at the same time"
        ) {
            MdocNfcEngagementHelper(
                eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
                onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover -> },
                onError = { error -> },
                staticHandoverMethods = getConnectionMethods(),
                negotiatedHandoverPicker = { methods -> methods.first() }
            )
        }


        assertFailsWith(
            IllegalStateException::class,
            "Must have at least one ConnectionMethod for static handover"
        ) {
            MdocNfcEngagementHelper(
                eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
                onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover -> },
                onError = { error -> },
                staticHandoverMethods = listOf()
            )
        }

        MdocNfcEngagementHelper(
            eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover -> },
            onError = { error -> },
            negotiatedHandoverPicker = { methods -> methods.first() }
        )

        MdocNfcEngagementHelper(
            eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
            onHandoverComplete = { connectionMethods, encodedDeviceEngagement, handover -> },
            onError = { error -> },
            staticHandoverMethods = getConnectionMethods()
        )
    }

    /**
     * Verifies that if a reader re-selects the NDEF file (`E104`) after already reading it during Static
     * Handover, [MdocNfcEngagementHelper] serves the cached NDEF payload without firing a duplicate
     * `onHandoverComplete` callback or raising an error.
     */
    @Test
    fun testStaticHandoverReselectNdefFile() = runTest {
        val staticHandoverConnectionMethods = getConnectionMethods()
        var handoverCompleteCalls = 0
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = getEDeviceKeyPub(),
            onHandoverComplete = { connectionMethods, _, _ ->
                handoverCompleteCalls += 1
                assertEquals(staticHandoverConnectionMethods, connectionMethods)
            },
            onError = { error ->
                fail("onError should not be called with $error")
            },
            staticHandoverMethods = staticHandoverConnectionMethods,
        )

        val tag = LoopbackIsoTag(engagementHelper)
        tag.selectApplication(Nfc.NDEF_APPLICATION_ID)
        tag.selectFile(Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID)
        tag.readBinary(0, 15)
        tag.selectFile(0xe104)
        val firstLengthBytes = tag.readBinary(0, 2)
        assertEquals(1, handoverCompleteCalls)

        // Re-select file 0xe104 within the same engagement without raising an error or duplicate callback
        tag.selectFile(0xe104)
        val secondLengthBytes = tag.readBinary(0, 2)
        assertEquals(1, handoverCompleteCalls)
        assertContentEquals(firstLengthBytes, secondLengthBytes)
    }

    @Test
    fun testCollisionResolutionRecordEncodingAndLenientMdocHandling() = runTest {
        // 1. Wire-format verification against NFC Forum CH 1.5 Section 7.3 & ISO 18013-5 Annex D ("91020263720102")
        val cr = CollisionResolutionRecord(0x0102)
        val crNdef = cr.generateNdefRecord()
        assertEquals(NdefRecord.Tnf.WELL_KNOWN, crNdef.tnf)
        assertEquals(Nfc.RTD_COLLISION_RESOLUTION, crNdef.type)
        assertEquals("0102", crNdef.payload.toByteArray().toHex())
        assertEquals(cr, CollisionResolutionRecord.fromNdefRecord(crNdef))

        val acNdef = AlternativeCarrierRecord(
            cps = AlternativeCarrierRecord.CPS_ACTIVE,
            carrierDataReference = "0",
        ).generateNdefRecord()
        val hrWithCr = HandoverRequestRecord(
            version = 0x15,
            embeddedMessage = NdefMessage(listOf(crNdef, acNdef)),
        ).generateNdefRecord()
        assertTrue(
            hrWithCr.payload.toByteArray().toHex().startsWith("1591020263720102"),
            "Expected Hr payload to start with version 0x15 + 'cr' record 91020263720102"
        )

        // Bounds and malformed payload checks
        assertFailsWith<IllegalArgumentException> { CollisionResolutionRecord(-1) }
        assertFailsWith<IllegalArgumentException> { CollisionResolutionRecord(0x10000) }
        assertNull(CollisionResolutionRecord.fromNdefRecord(acNdef))
        assertFailsWith<IllegalArgumentException> {
            CollisionResolutionRecord.fromNdefRecord(
                NdefRecord(
                    tnf = NdefRecord.Tnf.WELL_KNOWN,
                    type = Nfc.RTD_COLLISION_RESOLUTION,
                    payload = ByteString(byteArrayOf(0x01)),
                )
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CollisionResolutionRecord.fromNdefRecord(
                NdefRecord(
                    tnf = NdefRecord.Tnf.WELL_KNOWN,
                    type = Nfc.RTD_COLLISION_RESOLUTION,
                    payload = ByteString(byteArrayOf(0x01, 0x02, 0x03)),
                )
            )
        }

        // 2. Verify mdocReaderNfcHandover emits CollisionResolutionRecord as first embedded record in Hr
        val expectedSeededCr = CollisionResolutionRecord.create(Random(12345))
        var capturedHrRecord: HandoverRequestRecord? = null
        val engagementHelper = MdocNfcEngagementHelper(
            eDeviceKey = getEDeviceKeyPub(),
            onHandoverComplete = { _, _, handover ->
                val hrMessage = NdefMessage.fromEncoded(handover.asArray[1].asBstr.toByteArray())
                capturedHrRecord = HandoverRequestRecord.fromNdefRecord(hrMessage.records.first())
            },
            onError = { error -> fail("Unexpected error: $error") },
            negotiatedHandoverPicker = { methods -> methods.first() },
        )
        val handoverResult = mdocReaderNfcHandover(
            tag = LoopbackIsoTag(engagementHelper),
            negotiatedHandoverConnectionMethods = getConnectionMethods(),
            options = MdocReaderNfcHandoverOptions(
                engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
                random = Random(12345),
            ),
        )
        assertNotNull(handoverResult)
        val hrEmbedded = assertNotNull(capturedHrRecord).embeddedMessage.records
        assertTrue(hrEmbedded.size >= 2)
        assertEquals(expectedSeededCr, CollisionResolutionRecord.fromNdefRecord(hrEmbedded.first()))
        assertNotNull(AlternativeCarrierRecord.fromNdefRecord(hrEmbedded[1]))

        // 3. Verify MdocNfcEngagementHelper leniently accepts Hr messages with missing, misplaced,
        //    duplicated, or malformed "cr" records (logging a warning rather than failing)
        val nfcBundle = MdocConnectionMethod.encodeNdefHandoverCarriers(
            methods = listOf(MdocConnectionMethod.Nfc(4096, 4096)),
            handoverType = MdocNfcHandoverType.NEGOTIATED_HR,
        ).single()
        val acRec = nfcBundle.alternativeCarrierRecord.generateNdefRecord()
        val malformedCrRec = NdefRecord(
            tnf = NdefRecord.Tnf.WELL_KNOWN,
            type = Nfc.RTD_COLLISION_RESOLUTION,
            payload = ByteString(byteArrayOf(0x42)),
        )
        for (embeddedList in listOf(
            listOf(acRec),                       // missing "cr"
            listOf(acRec, crNdef),               // "cr" not first
            listOf(crNdef, crNdef, acRec),       // duplicate "cr"
            listOf(malformedCrRec, acRec),       // malformed 1-byte "cr"
        )) {
            var completed = false
            val lenientHelper = MdocNfcEngagementHelper(
                eDeviceKey = getEDeviceKeyPub(),
                onHandoverComplete = { cms, _, _ ->
                    completed = true
                    assertEquals(1, cms.size)
                },
                onError = { error -> fail("Expected lenient acceptance, got $error") },
                negotiatedHandoverPicker = { methods -> methods.first() },
            )
            val tag = LoopbackIsoTag(lenientHelper)
            tag.selectApplication(Nfc.NDEF_APPLICATION_ID)
            tag.selectFile(Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID)
            val ccFile = tag.readBinary(0, 15)
            val ndefFileId = ((ccFile[9].toInt() and 0xff) shl 8) or (ccFile[10].toInt() and 0xff)
            tag.selectFile(ndefFileId)
            val initialMsg = tag.ndefReadMessage()
            val hspr = initialMsg.records.mapNotNull { ServiceParameterRecord.fromNdefRecord(it) }.single()
            tag.ndefTransact(
                NdefMessage(listOf(ServiceSelectRecord(Nfc.SERVICE_NAME_CONNECTION_HANDOVER).toNdefRecord())),
                hspr.wtInt,
                hspr.nWait,
            )
            val customHrMsg = NdefMessage(
                listOf(
                    HandoverRequestRecord(version = 0x15, embeddedMessage = NdefMessage(embeddedList)).generateNdefRecord(),
                    nfcBundle.carrierRecord,
                )
            )
            val hsMsg = tag.ndefTransact(customHrMsg, hspr.wtInt, hspr.nWait)
            assertTrue(completed)
            assertTrue(hsMsg.records.isNotEmpty())
        }
    }

    /**
     * Verifies that NFCv1 Static Handover chunks NDEF `READ BINARY` commands to respect both
     * [NfcIsoTag.maxTransceiveLength] (`100`, short-APDU `261`) and the Capability Container `MLe`
     * limit (`59`), and still succeeds when read-only tags advertise `MLc = 0`.
     */
    @Test
    fun testStaticHandoverRespectsMaxTransceiveLengthAndMle() = runTest {
        val staticMethods = getConnectionMethods()
        val eDeviceKeyPub = getEDeviceKeyPub()

        val scenarios = listOf(
            Triple(100, null, null),
            Triple(261, null, null),
            Triple(65536, 59, 0),
        )
        for ((maxLen, mle, mlc) in scenarios) {
            val engagementHelper = MdocNfcEngagementHelper(
                eDeviceKey = eDeviceKeyPub,
                onHandoverComplete = { _, _, _ -> },
                onError = { error -> fail("Unexpected error: $error") },
                staticHandoverMethods = staticMethods,
            )
            val tag = LoopbackIsoTag(
                engagementHelper = engagementHelper,
                maxTransceiveLength = maxLen,
                overrideCcMle = mle,
                overrideCcMlc = mlc,
            )
            val result = mdocReaderNfcHandover(
                tag = tag,
                negotiatedHandoverConnectionMethods = emptyList(),
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
                ),
            )
            assertNotNull(result)
            assertEquals(MdocHandoverType.STATIC_HANDOVER, result.type)
            assertEquals(staticMethods, result.connectionMethods)

            val readCommands = tag.commands.filter { it.ins == Nfc.INS_READ_BINARY }
            assertTrue(readCommands.size > 3)
            assertTrue(readCommands.all { it.encode().size <= maxLen })
            if (maxLen == 261) {
                assertTrue(readCommands.all { it.encode().size == 5 && it.le <= 0x100 })
            }
            if (mle != null) {
                assertTrue(readCommands.all { it.le <= mle })
            }
        }

        // Invalid MLe = 0 in CC file must fail cleanly
        val invalidMleHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { _, _, _ -> },
            onError = { error -> fail("Unexpected error: $error") },
            staticHandoverMethods = staticMethods,
        )
        assertFailsWith<IllegalStateException> {
            mdocReaderNfcHandover(
                tag = LoopbackIsoTag(invalidMleHelper, overrideCcMle = 0),
                negotiatedHandoverConnectionMethods = emptyList(),
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY
                ),
            )
        }
    }

    /**
     * Verifies that NFCv1 Negotiated Handover chunks `UPDATE BINARY` (`ndefTransact`) and
     * `READ BINARY` (`ndefReadMessage`) commands so every APDU stays within
     * [NfcIsoTag.maxTransceiveLength] (`100`, `253`, `261`) as well as Capability Container
     * `MLc` (`20`) and `MLe` (`25`), and rejects `MLc = 0` for Negotiated Handover.
     */
    @Test
    fun testNegotiatedHandoverRespectsMaxTransceiveLengthAndMlcMle() = runTest {
        val connectionMethods = getConnectionMethods()
        val eDeviceKeyPub = getEDeviceKeyPub()
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val largeReaderEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
            addOtherInfo(-7L, Bstr(ByteString(ByteArray(300) { (it and 0xff).toByte() })))
        }

        val scenarios = listOf(
            Triple(100, null, null),
            Triple(253, null, null),
            Triple(261, null, null),
            Triple(65536, 25, 20),
        )
        for ((maxLen, mle, mlc) in scenarios) {
            val engagementHelper = MdocNfcEngagementHelper(
                eDeviceKey = eDeviceKeyPub,
                onHandoverComplete = { _, _, _ -> },
                onError = { error -> fail("Unexpected error: $error") },
                negotiatedHandoverPicker = { methods -> methods.first() },
            )
            val tag = LoopbackIsoTag(
                engagementHelper = engagementHelper,
                maxTransceiveLength = maxLen,
                overrideCcMle = mle,
                overrideCcMlc = mlc,
            )
            val result = mdocReaderNfcHandover(
                tag = tag,
                negotiatedHandoverConnectionMethods = connectionMethods,
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
                    readerEngagement = largeReaderEngagement,
                    random = Random(42),
                ),
            )
            assertNotNull(result)
            assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, result.type)
            assertEquals(listOf(connectionMethods.first()), result.connectionMethods)

            val updateCommands = tag.commands.filter { it.ins == Nfc.INS_UPDATE_BINARY }
            val readCommands = tag.commands.filter { it.ins == Nfc.INS_READ_BINARY }
            assertTrue(updateCommands.size > 3)
            assertTrue(readCommands.size > 3)
            if (maxLen == 261) {
                assertTrue(readCommands.all { it.encode().size == 5 && it.le <= 0x100 })
            }
            if (mlc != null) {
                assertTrue(updateCommands.all { it.payload.size <= mlc })
            }
            if (mle != null) {
                assertTrue(readCommands.all { it.le <= mle })
            }
        }

        // Negotiated Handover must reject MLc = 0 in CC file
        val zeroMlcHelper = MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKeyPub,
            onHandoverComplete = { _, _, _ -> },
            onError = { error -> fail("Unexpected error: $error") },
            negotiatedHandoverPicker = { methods -> methods.first() },
        )
        assertFailsWith<IllegalStateException> {
            mdocReaderNfcHandover(
                tag = LoopbackIsoTag(zeroMlcHelper, overrideCcMle = 256, overrideCcMlc = 0),
                negotiatedHandoverConnectionMethods = connectionMethods,
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY,
                ),
            )
        }
    }
}