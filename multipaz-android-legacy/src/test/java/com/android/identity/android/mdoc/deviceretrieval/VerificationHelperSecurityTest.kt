package com.android.identity.android.mdoc.deviceretrieval

import android.content.Context
import android.util.Base64
import com.android.identity.android.legacy.Crypto
import com.android.identity.android.mdoc.transport.DataTransport
import com.android.identity.android.mdoc.transport.DataTransportOptions
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethod
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodBle
import com.android.identity.mdoc.engagement.EngagementGenerator
import kotlinx.io.bytestring.ByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.EcCurve
import org.multipaz.util.UUID
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.concurrent.Executor

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class VerificationHelperSecurityTest {

    private class RecordingDataTransport(
        context: Context,
    ) : DataTransport(
        context = context,
        role = Role.MDOC_READER,
        options = DataTransportOptions.Builder().build(),
    ) {
        var closed = false

        override val connectionMethodForTransport: MdocConnectionMethod
            get() = MdocConnectionMethodBle(
                supportsPeripheralServerMode = true,
                supportsCentralClientMode = false,
                peripheralServerModeUuid = UUID.fromString("0000fff0-0000-1000-8000-00805f9b34fb"),
                centralClientModeUuid = null,
            )

        override fun setEDeviceKeyBytes(encodedEDeviceKeyBytes: ByteArray) {}

        override fun connect() {}

        override fun close() {
            closed = true
            inhibitCallbacks()
        }

        override fun sendMessage(data: ByteArray) {}

        override fun sendTransportSpecificTerminationMessage() {}

        override fun supportsTransportSpecificTerminationMessage(): Boolean = false

        fun emitMessage(data: ByteArray) {
            reportMessageReceived(data)
        }
    }

    private class RecordingListener : VerificationHelper.Listener {
        val readerEngagements = mutableListOf<ByteArray>()
        val connectionMethods = mutableListOf<List<MdocConnectionMethod>>()
        var deviceConnectedCount = 0
        val responses = mutableListOf<ByteArray>()
        val disconnectedFlags = mutableListOf<Boolean>()
        val errors = mutableListOf<Throwable>()

        override fun onReaderEngagementReady(readerEngagement: ByteArray) {
            readerEngagements.add(readerEngagement)
        }

        override fun onDeviceEngagementReceived(connectionMethods: List<MdocConnectionMethod>) {
            this.connectionMethods.add(connectionMethods)
        }

        override fun onMoveIntoNfcField() {}

        override fun onDeviceConnected() {
            deviceConnectedCount += 1
        }

        override fun onDeviceDisconnected(transportSpecificTermination: Boolean) {
            disconnectedFlags.add(transportSpecificTermination)
        }

        override fun onResponseReceived(deviceResponseBytes: ByteArray) {
            responses.add(deviceResponseBytes)
        }

        override fun onError(error: Throwable) {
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

    @Test
    fun testQrEngagementPositiveControlAndMalformedInputs() {
        val context = RuntimeEnvironment.getApplication()
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val bleCm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = true,
            supportsCentralClientMode = false,
            peripheralServerModeUuid = UUID.fromString("0000fff0-0000-1000-8000-00805f9b34fb"),
            centralClientModeUuid = null,
        )
        val validEngagement = EngagementGenerator(
            eDeviceKey.publicKey,
            EngagementGenerator.ENGAGEMENT_VERSION_1_0,
        ).apply {
            addConnectionMethods(listOf(bleCm))
        }.generate()
        val validUri = "mdoc:" + Base64.encodeToString(
            validEngagement,
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
        )

        // Positive control
        run {
            val uncaught = mutableListOf<Throwable>()
            val listener = RecordingListener()
            val helper = VerificationHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
            ).build()
            helper.setDeviceEngagementFromQrCode(validUri)
            assertTrue(uncaught.isEmpty())
            assertTrue(listener.errors.isEmpty())
            assertEquals(1, listener.connectionMethods.size)
        }

        // Negative cases: invalid base64, invalid CBOR, invalid DeviceEngagement
        for (badUri in listOf(
            "mdoc:not-valid-base64!!!",
            "mdoc:" + Base64.encodeToString(
                byteArrayOf(0xFF.toByte()),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
            ),
            "mdoc:" + Base64.encodeToString(
                Cbor.encode(Uint(1u)).toByteArray(),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
            ),
        )) {
            val uncaught = mutableListOf<Throwable>()
            val listener = RecordingListener()
            val helper = VerificationHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
            ).build()
            helper.setDeviceEngagementFromQrCode(badUri)
            assertTrue(uncaught.isEmpty())
            assertTrue(listener.connectionMethods.isEmpty())
            assertEquals(1, listener.errors.size)
            assertThrows(IllegalStateException::class.java) { helper.sessionTranscript }
        }
    }

    @Test
    fun testReverseEngagementMessageDataPositiveAndMalformedInputs() {
        val context = RuntimeEnvironment.getApplication()
        val readerEngagement = EngagementGenerator(
            Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
            EngagementGenerator.ENGAGEMENT_VERSION_1_1,
        ).generate()

        // Positive control
        run {
            val uncaught = mutableListOf<Throwable>()
            val listener = RecordingListener()
            val transport = RecordingDataTransport(context)
            val helper = VerificationHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
            ).build()
            helper.setReverseEngagementTransportForTesting(transport, readerEngagement)

            val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val deviceEngagement = EngagementGenerator(
                eDeviceKey.publicKey,
                EngagementGenerator.ENGAGEMENT_VERSION_1_1,
            ).generate()
            val messageData = Cbor.encode(
                buildCborMap {
                    putTaggedEncodedCbor("deviceEngagementBytes", ByteString(deviceEngagement))
                }
            ).toByteArray()
            transport.emitMessage(messageData)

            assertTrue(uncaught.isEmpty())
            assertTrue(listener.errors.isEmpty())
            assertEquals(1, listener.deviceConnectedCount)
        }

        // Negative cases: invalid CBOR, non-map CBOR, missing/wrong-tag deviceEngagementBytes,
        // malformed DeviceEngagement, Ed25519 (non-ECDH) eDeviceKey
        val ed25519DeviceEngagement = EngagementGenerator(
            Crypto.createEcPrivateKey(EcCurve.ED25519).publicKey,
            EngagementGenerator.ENGAGEMENT_VERSION_1_1,
        ).generate()
        val malformedMessages = listOf(
            byteArrayOf(0xFF.toByte()),
            Cbor.encode(Uint(1u)).toByteArray(),
            Cbor.encode(buildCborMap { put("other", 1) }).toByteArray(),
            Cbor.encode(buildCborMap { put("deviceEngagementBytes", Tagged(25, Bstr(ByteString(1)))) }).toByteArray(),
            Cbor.encode(buildCborMap { put("deviceEngagementBytes", Tagged(Tagged.ENCODED_CBOR, Tstr("bad"))) }).toByteArray(),
            Cbor.encode(buildCborMap { putTaggedEncodedCbor("deviceEngagementBytes", ByteString(0xFF.toByte())) }).toByteArray(),
            Cbor.encode(buildCborMap { putTaggedEncodedCbor("deviceEngagementBytes", ByteString(ed25519DeviceEngagement)) }).toByteArray(),
        )

        for (badMessage in malformedMessages) {
            val uncaught = mutableListOf<Throwable>()
            val listener = RecordingListener()
            val transport = RecordingDataTransport(context)
            val helper = VerificationHelper.Builder(
                context,
                listener,
                createStrictDirectExecutor(uncaught),
            ).build()
            helper.setReverseEngagementTransportForTesting(transport, readerEngagement)

            transport.emitMessage(badMessage)

            assertTrue(uncaught.isEmpty())
            assertTrue(transport.closed)
            assertEquals(0, listener.deviceConnectedCount)
            assertEquals(1, listener.errors.size)
            assertThrows(IllegalStateException::class.java) { helper.sessionTranscript }
            // disconnect() must not NPE when sessionEncryptionReader is null
            helper.disconnect()
        }
    }
}
