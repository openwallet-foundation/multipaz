package com.android.identity.android.mdoc.deviceretrieval

import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.content.Context
import com.android.identity.android.legacy.Crypto
import com.android.identity.android.mdoc.sessionencryption.SessionEncryption
import com.android.identity.android.mdoc.transport.DataTransport
import com.android.identity.android.mdoc.transport.DataTransportOptions
import com.android.identity.android.mdoc.transport.GattServer
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethod
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodNfc
import com.android.identity.mdoc.engagement.EngagementGenerator
import kotlinx.io.bytestring.ByteString
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborMap
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseKey
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.Constants
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.UUID
import java.util.concurrent.Executor

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class DeviceRetrievalHelperSecurityTest {

    private class RecordingDataTransport(
        context: Context,
    ) : DataTransport(
        context = context,
        role = Role.MDOC,
        options = DataTransportOptions.Builder().build(),
    ) {
        val sentMessages = mutableListOf<ByteArray>()
        var closed = false
        var connected = false
        var throwOnSend: Exception? = null
        var eDeviceKeyBytesSet: ByteArray? = null

        override val connectionMethodForTransport: MdocConnectionMethod
            get() = MdocConnectionMethodNfc(0xffff, 0x10000)

        override fun setEDeviceKeyBytes(encodedEDeviceKeyBytes: ByteArray) {
            eDeviceKeyBytesSet = encodedEDeviceKeyBytes
        }

        override fun connect() {
            connected = true
        }

        override fun close() {
            closed = true
            inhibitCallbacks()
        }

        override fun sendMessage(data: ByteArray) {
            throwOnSend?.let { throw it }
            sentMessages.add(data)
        }

        override fun sendTransportSpecificTerminationMessage() {}

        override fun supportsTransportSpecificTerminationMessage(): Boolean = false

        fun emitConnected() {
            reportConnected()
        }

        fun emitMessage(data: ByteArray) {
            reportMessageReceived(data)
        }

        fun emitError(error: Throwable) {
            reportError(error)
        }
    }

    private class RecordingListener : DeviceRetrievalHelper.Listener {
        val events = mutableListOf<String>()
        val receivedReaderKeys = mutableListOf<EcPublicKey>()
        val receivedRequests = mutableListOf<ByteArray>()
        val disconnectedFlags = mutableListOf<Boolean>()
        val errors = mutableListOf<Throwable>()

        override fun onEReaderKeyReceived(eReaderKey: EcPublicKey) {
            events.add("eReaderKey")
            receivedReaderKeys.add(eReaderKey)
        }

        override fun onDeviceRequest(deviceRequestBytes: ByteArray) {
            events.add("deviceRequest")
            receivedRequests.add(deviceRequestBytes)
        }

        override fun onDeviceDisconnected(transportSpecificTermination: Boolean) {
            events.add("disconnected")
            disconnectedFlags.add(transportSpecificTermination)
        }

        override fun onError(error: Throwable) {
            events.add("error")
            errors.add(error)
        }
    }

    private fun createStrictDirectExecutor(uncaught: MutableList<Throwable>): Executor =
        Executor { runnable ->
            try {
                runnable.run()
            } catch (t: Throwable) {
                uncaught.add(t)
                throw t
            }
        }

    private fun createDeviceEngagement(eDeviceKey: EcPublicKey): ByteArray =
        EngagementGenerator(eDeviceKey, EngagementGenerator.ENGAGEMENT_VERSION_1_0).generate()

    private fun createSessionTranscript(
        deviceEngagement: ByteArray,
        encodedEReaderKey: ByteString,
        handover: ByteArray,
    ): ByteArray = Cbor.encode(
        CborArray.builder()
            .addTaggedEncodedCbor(ByteString(deviceEngagement))
            .addTaggedEncodedCbor(encodedEReaderKey)
            .add(RawCbor(ByteString(handover)))
            .end()
            .build()
    ).toByteArray()

    private fun buildSessionEstablishmentWithKey(
        encodedCoseKey: ByteString,
        dataPayload: ByteString = ByteString(0x01, 0x02, 0x03),
    ): ByteArray = Cbor.encode(
        buildCborMap {
            putTaggedEncodedCbor("eReaderKey", encodedCoseKey)
            put("data", dataPayload)
        }
    ).toByteArray()

    private fun decodeStatus(encodedSessionData: ByteArray): Long {
        val map = Cbor.decode(ByteString(encodedSessionData))
        assertFalse(map.hasKey("data"))
        return map["status"].asNumber
    }

    private fun assertRejectedWithStatus(
        malformedMessage: ByteArray,
        expectedStatus: Long,
        eDeviceCurve: EcCurve = EcCurve.P256,
    ) {
        val context = RuntimeEnvironment.getApplication()
        val uncaught = mutableListOf<Throwable>()
        val transport = RecordingDataTransport(context)
        val listener = RecordingListener()
        val eDeviceKey = Crypto.createEcPrivateKey(eDeviceCurve)
        val deviceEngagement = createDeviceEngagement(eDeviceKey.publicKey)
        val handover = Cbor.encode(Simple.NULL).toByteArray()

        val helper = DeviceRetrievalHelper.Builder(
            context,
            listener,
            createStrictDirectExecutor(uncaught),
            eDeviceKey,
        )
            .useForwardEngagement(transport, deviceEngagement, handover)
            .build()

        transport.emitMessage(malformedMessage)

        assertTrue("Expected no uncaught executor exceptions", uncaught.isEmpty())
        assertTrue(transport.closed)
        assertEquals(1, transport.sentMessages.size)
        assertEquals(expectedStatus, decodeStatus(transport.sentMessages[0]))
        assertEquals(1, listener.errors.size)
        assertTrue(listener.receivedReaderKeys.isEmpty())
        assertTrue(listener.receivedRequests.isEmpty())
        assertThrows(IllegalStateException::class.java) { helper.eReaderKey }
        assertThrows(IllegalStateException::class.java) { helper.sessionTranscript }
    }

    @Test
    fun testForwardEngagementPositiveControl() {
        val context = RuntimeEnvironment.getApplication()
        val uncaught = mutableListOf<Throwable>()
        val transport = RecordingDataTransport(context)
        val listener = RecordingListener()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deviceEngagement = createDeviceEngagement(eDeviceKey.publicKey)
        val handover = Cbor.encode(Simple.NULL).toByteArray()

        val helper = DeviceRetrievalHelper.Builder(
            context,
            listener,
            createStrictDirectExecutor(uncaught),
            eDeviceKey,
        )
            .useForwardEngagement(transport, deviceEngagement, handover)
            .build()

        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encodedEReaderKey = Cbor.encode(eReaderKey.publicKey.toCoseKey().toDataItem())
        val transcript = createSessionTranscript(deviceEngagement, encodedEReaderKey, handover)
        val readerSession = SessionEncryption(
            MdocRole.MDOC_READER,
            eReaderKey,
            eDeviceKey.publicKey,
            transcript,
        )
        val requestPlaintext = byteArrayOf(0xA1.toByte(), 0x00, 0x63, '1'.code.toByte(), '.'.code.toByte(), '0'.code.toByte())
        val firstMessage = readerSession.encryptMessage(requestPlaintext, null)

        transport.emitMessage(firstMessage)

        assertTrue(uncaught.isEmpty())
        assertTrue(listener.errors.isEmpty())
        assertEquals(listOf("eReaderKey", "deviceRequest"), listener.events)
        assertEquals(eReaderKey.publicKey, listener.receivedReaderKeys.single())
        assertArrayEquals(requestPlaintext, listener.receivedRequests.single())
        assertEquals(eReaderKey.publicKey, helper.eReaderKey)
        assertArrayEquals(transcript, helper.sessionTranscript)

        val responsePlaintext = byteArrayOf(0x0A, 0x0B, 0x0C)
        helper.sendDeviceResponse(responsePlaintext, null)
        assertEquals(1, transport.sentMessages.size)
        val (decryptedResponse, respStatus) = readerSession.decryptMessage(transport.sentMessages[0])
        assertArrayEquals(responsePlaintext, decryptedResponse)
        assertEquals(null, respStatus)

        val termMsg = readerSession.encryptMessage(null, Constants.SESSION_DATA_STATUS_SESSION_TERMINATION)
        transport.emitMessage(termMsg)
        assertTrue(transport.closed)
        assertEquals(listOf(false), listener.disconnectedFlags)
        assertTrue(listener.errors.isEmpty())
    }

    @Test
    fun testBleGattServerPocMalformedFirstMessageDoesNotCrash() {
        val context = RuntimeEnvironment.getApplication()
        val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val remoteDevice = bluetoothManager.adapter.getRemoteDevice("00:11:22:33:44:55")

        val serviceUuid = UUID.fromString("0000fff0-0000-1000-8000-00805f9b34fb")
        val stateUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val c2sUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val s2cUuid = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")

        val stateChar = BluetoothGattCharacteristic(
            stateUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val c2sChar = BluetoothGattCharacteristic(
            c2sUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )

        val gattServer = GattServer(
            context = context,
            bluetoothManager = bluetoothManager,
            serviceUuid = serviceUuid,
            encodedEDeviceKeyBytes = null,
            characteristicStateUuid = stateUuid,
            characteristicClient2ServerUuid = c2sUuid,
            characteristicServer2ClientUuid = s2cUuid,
            characteristicIdentUuid = null,
            characteristicL2CAPUuid = null,
        )

        val uncaught = mutableListOf<Throwable>()
        val transport = RecordingDataTransport(context)
        val listener = RecordingListener()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deviceEngagement = createDeviceEngagement(eDeviceKey.publicKey)
        val handover = Cbor.encode(Simple.NULL).toByteArray()

        var peerConnectedCount = 0
        gattServer.listener = object : GattServer.Listener {
            override fun onPeerConnected() {
                peerConnectedCount += 1
            }

            override fun onPeerDisconnected() {}

            override fun onMessageReceived(data: ByteArray) {
                transport.emitMessage(data)
            }

            override fun onTransportSpecificSessionTermination() {}

            override fun onError(error: Throwable) {
                transport.emitError(error)
            }
        }

        // First central connects via 0x01 on State before DeviceRetrievalHelper takes over transport
        gattServer.onCharacteristicWriteRequest(
            device = remoteDevice,
            requestId = 1,
            characteristic = stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        assertEquals(1, peerConnectedCount)

        val helper = DeviceRetrievalHelper.Builder(
            context,
            listener,
            createStrictDirectExecutor(uncaught),
            eDeviceKey,
        )
            .useForwardEngagement(transport, deviceEngagement, handover)
            .build()

        // Duplicate 0x01 write on State must be ignored (no second onPeerConnected -> no onConnected crash)
        gattServer.onCharacteristicWriteRequest(
            device = remoteDevice,
            requestId = 2,
            characteristic = stateChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x01),
        )
        assertEquals(1, peerConnectedCount)

        // Exact GHSA-8pwf-g562-pc6h PoC: 0x00 0xFF (last chunk, invalid CBOR payload 0xFF)
        gattServer.onCharacteristicWriteRequest(
            device = remoteDevice,
            requestId = 3,
            characteristic = c2sChar,
            preparedWrite = false,
            responseNeeded = false,
            offset = 0,
            value = byteArrayOf(0x00, 0xFF.toByte()),
        )

        assertTrue(uncaught.isEmpty())
        assertTrue(transport.closed)
        assertEquals(1, transport.sentMessages.size)
        assertEquals(
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
            decodeStatus(transport.sentMessages[0]),
        )
        assertEquals(1, listener.errors.size)
        assertTrue(listener.receivedReaderKeys.isEmpty())
        assertThrows(IllegalStateException::class.java) { helper.eReaderKey }
    }

    @Test
    fun testEnsureSessionEncryptionRejectsMalformedCborAndKeyVectors() {
        // 1. Invalid CBOR (0xFF and truncated) -> status 11
        assertRejectedWithStatus(
            byteArrayOf(0xFF.toByte()),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            byteArrayOf(0x58, 0x20, 0x01),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )

        // 2. Deeply nested CBOR (> MAX_DECODE_DEPTH = 100) -> status 11
        val deeplyNested = ByteArray(111) { 0x81.toByte() }.apply { this[lastIndex] = 0x00 }
        assertRejectedWithStatus(
            deeplyNested,
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )

        // 3. Non-map CBOR items -> status 11
        assertRejectedWithStatus(Cbor.encode(Uint(0u)).toByteArray(), Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING)
        assertRejectedWithStatus(Cbor.encode(CborArray.builder().end().build()).toByteArray(), Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING)
        assertRejectedWithStatus(Cbor.encode(Bstr(ByteString(1, 2))).toByteArray(), Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING)
        assertRejectedWithStatus(Cbor.encode(Simple.NULL).toByteArray(), Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING)

        // 4. Missing, non-tagged, wrong-tagged, and tagged-non-bstr eReaderKey -> status 11
        assertRejectedWithStatus(
            Cbor.encode(buildCborMap { put("data", ByteString(1)) }).toByteArray(),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            Cbor.encode(buildCborMap { put("eReaderKey", ByteString(1)) }).toByteArray(),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            Cbor.encode(buildCborMap { put("eReaderKey", Tagged(25, Bstr(ByteString(1)))) }).toByteArray(),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            Cbor.encode(buildCborMap { put("eReaderKey", Tagged(Tagged.ENCODED_CBOR, Tstr("bad"))) }).toByteArray(),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )

        // 5. eReaderKey bstr with invalid CBOR, non-map, missing kty/crv/x/y, unknown crv, off-curve point -> status 11
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(ByteString(0xFF.toByte())),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(Cbor.encode(Uint(1u))),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(Cbor.encode(buildCborMap { put(1, 2) })),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(
                Cbor.encode(
                    CoseKey(
                        mapOf(
                            Cose.COSE_KEY_KTY.toCoseLabel to Uint(Cose.COSE_KEY_TYPE_EC2.toULong()),
                            Cose.COSE_KEY_PARAM_CRV.toCoseLabel to Uint(999u),
                            Cose.COSE_KEY_PARAM_X.toCoseLabel to Bstr(ByteString(ByteArray(32))),
                            Cose.COSE_KEY_PARAM_Y.toCoseLabel to Bstr(ByteString(ByteArray(32))),
                        )
                    ).toDataItem()
                )
            ),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        // Off-curve P-256 point (x=1, y=1)
        val one = ByteString(ByteArray(32).apply { this[31] = 1 })
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(
                Cbor.encode(
                    CoseKey(
                        mapOf(
                            Cose.COSE_KEY_KTY.toCoseLabel to Uint(Cose.COSE_KEY_TYPE_EC2.toULong()),
                            Cose.COSE_KEY_PARAM_CRV.toCoseLabel to Uint(EcCurve.P256.coseCurveIdentifier.toULong()),
                            Cose.COSE_KEY_PARAM_X.toCoseLabel to Bstr(one),
                            Cose.COSE_KEY_PARAM_Y.toCoseLabel to Bstr(one),
                        )
                    ).toDataItem()
                )
            ),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )

        // 6. Valid P-384 eReaderKey against P-256 eDeviceKey -> status 10
        val p384ReaderKey = Crypto.createEcPrivateKey(EcCurve.P384)
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(Cbor.encode(p384ReaderKey.publicKey.toCoseKey().toDataItem())),
            Constants.SESSION_DATA_STATUS_ERROR_SESSION_ENCRYPTION,
            eDeviceCurve = EcCurve.P256,
        )

        // 7. Valid Ed25519 eReaderKey (non-ECDH) -> status 10
        val ed25519ReaderKey = Crypto.createEcPrivateKey(EcCurve.ED25519)
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(Cbor.encode(ed25519ReaderKey.publicKey.toCoseKey().toDataItem())),
            Constants.SESSION_DATA_STATUS_ERROR_SESSION_ENCRYPTION,
            eDeviceCurve = EcCurve.P256,
        )
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(Cbor.encode(ed25519ReaderKey.publicKey.toCoseKey().toDataItem())),
            Constants.SESSION_DATA_STATUS_ERROR_SESSION_ENCRYPTION,
            eDeviceCurve = EcCurve.ED25519,
        )
    }

    @Test
    fun testDecryptMessageFailureVectorsFirstAndSubsequentMessages() {
        val readerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encodedReaderKey = Cbor.encode(readerKey.publicKey.toCoseKey().toDataItem())

        // First message: valid matching P-256 eReaderKey + corrupted GCM ciphertext -> status 10
        assertRejectedWithStatus(
            buildSessionEstablishmentWithKey(encodedReaderKey, ByteString(ByteArray(32) { 0x5A })),
            Constants.SESSION_DATA_STATUS_ERROR_SESSION_ENCRYPTION,
        )

        // First message: valid matching P-256 eReaderKey + wrong CBOR types for data or status -> status 11
        assertRejectedWithStatus(
            Cbor.encode(
                buildCborMap {
                    putTaggedEncodedCbor("eReaderKey", encodedReaderKey)
                    put("data", 42)
                }
            ).toByteArray(),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )
        assertRejectedWithStatus(
            Cbor.encode(
                buildCborMap {
                    putTaggedEncodedCbor("eReaderKey", encodedReaderKey)
                    put("status", "not-an-int")
                }
            ).toByteArray(),
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
        )

        // Subsequent message failure after valid SessionEstablishment
        val context = RuntimeEnvironment.getApplication()
        for ((secondMessage, expectedStatus) in listOf(
            byteArrayOf(0xFF.toByte()) to Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
            Cbor.encode(buildCborMap { put("data", ByteString(ByteArray(24) { 0x11 })) }).toByteArray() to
                Constants.SESSION_DATA_STATUS_ERROR_SESSION_ENCRYPTION,
        )) {
            val uncaught = mutableListOf<Throwable>()
            val transport = RecordingDataTransport(context)
            val listener = RecordingListener()
            val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val deviceEngagement = createDeviceEngagement(eDeviceKey.publicKey)
            val handover = Cbor.encode(Simple.NULL).toByteArray()
            DeviceRetrievalHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
                eDeviceKey,
            )
                .useForwardEngagement(transport, deviceEngagement, handover)
                .build()

            val transcript = createSessionTranscript(deviceEngagement, encodedReaderKey, handover)
            val readerSession = SessionEncryption(
                MdocRole.MDOC_READER,
                readerKey,
                eDeviceKey.publicKey,
                transcript,
            )
            transport.emitMessage(readerSession.encryptMessage(byteArrayOf(1, 2, 3), null))
            assertEquals(1, listener.receivedRequests.size)

            transport.emitMessage(secondMessage)

            assertTrue(uncaught.isEmpty())
            assertTrue(transport.closed)
            assertEquals(1, transport.sentMessages.size)
            assertEquals(expectedStatus, decodeStatus(transport.sentMessages[0]))
            assertEquals(1, listener.errors.size)
        }
    }

    @Test
    fun testEarlyQueuedMalformedMessageBeforeBuildHandledWithoutThrowing() {
        val context = RuntimeEnvironment.getApplication()
        val uncaught = mutableListOf<Throwable>()
        val transport = RecordingDataTransport(context)
        val listener = RecordingListener()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // Queued before DeviceRetrievalHelper.Builder.build()
        transport.emitMessage(byteArrayOf(0xFF.toByte()))
        transport.emitMessage(byteArrayOf(0xFF.toByte()))

        val helper = DeviceRetrievalHelper.Builder(
            context,
            listener,
            createStrictDirectExecutor(uncaught),
            eDeviceKey,
        )
            .useForwardEngagement(
                transport,
                createDeviceEngagement(eDeviceKey.publicKey),
                Cbor.encode(Simple.NULL).toByteArray(),
            )
            .build()

        assertNotNull(helper)
        assertTrue(uncaught.isEmpty())
        assertTrue(transport.closed)
        assertEquals(1, transport.sentMessages.size)
        assertEquals(
            Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
            decodeStatus(transport.sentMessages[0]),
        )
        assertEquals(1, listener.errors.size)
        assertTrue(listener.receivedReaderKeys.isEmpty())
    }

    @Test
    fun testReverseEngagementMalformedFirstMessageAndMalformedReaderEngagement() {
        val context = RuntimeEnvironment.getApplication()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val validReaderEngagement = EngagementGenerator(
            eReaderKey.publicKey,
            EngagementGenerator.ENGAGEMENT_VERSION_1_1,
        ).generate()

        // 1. Valid reverse engagement + malformed first messages -> status 11, close, onError
        for (badFirstMsg in listOf(
            byteArrayOf(0xFF.toByte()),
            Cbor.encode(Uint(5u)).toByteArray(),
        )) {
            val uncaught = mutableListOf<Throwable>()
            val transport = RecordingDataTransport(context)
            val listener = RecordingListener()
            DeviceRetrievalHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
                eDeviceKey,
            )
                .useReverseEngagement(transport, validReaderEngagement, null)
                .build()

            assertTrue(transport.connected)
            transport.emitConnected()
            assertEquals(1, transport.sentMessages.size) // MessageData with deviceEngagementBytes

            transport.emitMessage(badFirstMsg)

            assertTrue(uncaught.isEmpty())
            assertTrue(transport.closed)
            assertEquals(2, transport.sentMessages.size)
            assertEquals(
                Constants.SESSION_DATA_STATUS_ERROR_CBOR_DECODING,
                decodeStatus(transport.sentMessages[1]),
            )
            assertEquals(1, listener.errors.size)
        }

        // 2. Malformed readerEngagement passed to useReverseEngagement(...).build() -> close + onError
        val uncaught = mutableListOf<Throwable>()
        val transport = RecordingDataTransport(context)
        val listener = RecordingListener()
        DeviceRetrievalHelper.Builder(
            context,
            listener,
            createStrictDirectExecutor(uncaught),
            eDeviceKey,
        )
            .useReverseEngagement(transport, byteArrayOf(0xFF.toByte()), null)
            .build()

        assertTrue(uncaught.isEmpty())
        assertTrue(transport.closed)
        assertEquals(1, listener.errors.size)
    }

    @Test
    fun testUnexpectedOnConnectedAndSendFailureDuringErrorClose() {
        val context = RuntimeEnvironment.getApplication()

        // 1. Unexpected onConnected() in forward mode closes transport and calls onError cleanly
        run {
            val uncaught = mutableListOf<Throwable>()
            val transport = RecordingDataTransport(context)
            val listener = RecordingListener()
            val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
            DeviceRetrievalHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
                eDeviceKey,
            )
                .useForwardEngagement(
                    transport,
                    createDeviceEngagement(eDeviceKey.publicKey),
                    Cbor.encode(Simple.NULL).toByteArray(),
                )
                .build()

            transport.emitConnected()

            assertTrue(uncaught.isEmpty())
            assertTrue(transport.closed)
            assertEquals(1, listener.errors.size)
            assertTrue(listener.errors[0] is IllegalStateException)
        }

        // 2. sendMessage throwing during sendStatusAndClose still closes transport and delivers onError
        run {
            val uncaught = mutableListOf<Throwable>()
            val transport = RecordingDataTransport(context).apply {
                throwOnSend = IllegalStateException("peer already gone")
            }
            val listener = RecordingListener()
            val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
            DeviceRetrievalHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
                eDeviceKey,
            )
                .useForwardEngagement(
                    transport,
                    createDeviceEngagement(eDeviceKey.publicKey),
                    Cbor.encode(Simple.NULL).toByteArray(),
                )
                .build()

            transport.emitMessage(byteArrayOf(0xFF.toByte()))

            assertTrue(uncaught.isEmpty())
            assertTrue(transport.closed)
            assertTrue(transport.sentMessages.isEmpty())
            assertEquals(1, listener.errors.size)
        }
    }
}
