package com.android.identity.android.mdoc.transport

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.ContextWrapper
import com.android.identity.android.mdoc.engagement.NfcEngagementHelper
import com.android.identity.android.mdoc.engagement.QrEngagementHelper
import com.android.identity.android.util.NfcUtil
import com.android.identity.mdoc.connectionmethod.MdocConnectionMethodBle
import kotlinx.io.bytestring.ByteString
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.mdoc.transport.BluetoothNotEnabledException
import org.multipaz.mdoc.transport.BluetoothPermissionException
import org.multipaz.util.UUID
import org.multipaz.util.fromHex
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.UUID as JavaUuid
import java.util.concurrent.Executor

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class DataTransportBleExceptionsTest {

    private val context: Context
        get() = RuntimeEnvironment.getApplication()

    private val directExecutor = Executor { runnable -> runnable.run() }

    private val eDeviceKeyPub = EcPublicKeyDoubleCoordinate(
        curve = EcCurve.P256,
        x = "7104f7e2c2e95ca76482c0c963d454b7e5d053c5b59ce89d00ff7c7d7ab6ff7d".fromHex(),
        y = "f442821292c2453ec67c75233ea56e1734c211ae26b259fdf232b5b3d82b1ba2".fromHex(),
    )

    @After
    fun tearDown() {
        val manager = context.getSystemService(BluetoothManager::class.java)
        manager?.adapter?.let { adapter ->
            shadowOf(adapter).setBleScanAlwaysAvailable(true)
            shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)
        }
    }

    private fun setBluetoothOff(bleScanAlwaysAvailable: Boolean) {
        val manager = checkNotNull(context.getSystemService(BluetoothManager::class.java))
        val adapter = checkNotNull(manager.adapter)
        shadowOf(adapter).setBleScanAlwaysAvailable(bleScanAlwaysAvailable)
        shadowOf(adapter).setState(BluetoothAdapter.STATE_OFF)
    }

    private fun setBluetoothOn() {
        val manager = checkNotNull(context.getSystemService(BluetoothManager::class.java))
        val adapter = checkNotNull(manager.adapter)
        shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)
    }

    private fun createBleTransports(macAddress: ByteString? = null): List<DataTransportBle> {
        val uuid = UUID.randomUUID()
        val options = DataTransportOptions.Builder().build()
        val ccm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = false,
            supportsCentralClientMode = true,
            peripheralServerModeUuid = null,
            centralClientModeUuid = uuid,
            peripheralServerModePsm = null,
            peripheralServerModeMacAddress = macAddress,
        )
        val psm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = true,
            supportsCentralClientMode = false,
            peripheralServerModeUuid = uuid,
            centralClientModeUuid = null,
            peripheralServerModePsm = null,
            peripheralServerModeMacAddress = macAddress,
        )
        return listOf(
            DataTransportBle.fromConnectionMethod(context, ccm, DataTransport.Role.MDOC, options) as DataTransportBle,
            DataTransportBle.fromConnectionMethod(context, ccm, DataTransport.Role.MDOC_READER, options) as DataTransportBle,
            DataTransportBle.fromConnectionMethod(context, psm, DataTransport.Role.MDOC, options) as DataTransportBle,
            DataTransportBle.fromConnectionMethod(context, psm, DataTransport.Role.MDOC_READER, options) as DataTransportBle,
        )
    }

    private fun recordError(transport: DataTransport): List<Throwable> {
        val errors = mutableListOf<Throwable>()
        transport.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    errors.add(error)
                }
            },
            directExecutor,
        )
        return errors
    }

    @Test
    fun connectReportsBluetoothNotEnabledWhenStateOffWithoutBleScanAlwaysAvailable() {
        setBluetoothOff(bleScanAlwaysAvailable = false)
        for (transport in createBleTransports()) {
            val errors = recordError(transport)
            transport.connect()
            assertEquals("Expected 1 error for $transport", 1, errors.size)
            assertTrue(
                "Expected BluetoothNotEnabledException for $transport, got ${errors[0]}",
                errors[0] is BluetoothNotEnabledException,
            )
            assertTrue(transport.hasFailed)
            transport.close()
        }
    }

    @Test
    fun connectReportsBluetoothNotEnabledWhenStateBleOn() {
        setBluetoothOff(bleScanAlwaysAvailable = true)
        for (transport in createBleTransports()) {
            val errors = recordError(transport)
            transport.connect()
            assertEquals("Expected 1 error for $transport", 1, errors.size)
            assertTrue(
                "Expected BluetoothNotEnabledException for $transport, got ${errors[0]}",
                errors[0] is BluetoothNotEnabledException,
            )
            assertTrue(transport.hasFailed)
            transport.close()
        }
    }

    @Test
    fun connectWithDirectMacAddressReportsBluetoothNotEnabledWhenOff() {
        setBluetoothOff(bleScanAlwaysAvailable = false)
        val mac = ByteString(0x01, 0x02, 0x03, 0x04, 0x05, 0x06)
        for (transport in createBleTransports(macAddress = mac)) {
            val errors = recordError(transport)
            transport.connect()
            assertEquals(1, errors.size)
            assertTrue(errors[0] is BluetoothNotEnabledException)
            transport.close()
        }
    }

    @Test
    fun connectSucceedsWithoutErrorWhenBluetoothEnabledForCentralClientMode() {
        setBluetoothOn()
        val uuid = UUID.randomUUID()
        val cm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = false,
            supportsCentralClientMode = true,
            peripheralServerModeUuid = null,
            centralClientModeUuid = uuid,
        )
        val transport = DataTransportBle.fromConnectionMethod(
            context,
            cm,
            DataTransport.Role.MDOC,
            DataTransportOptions.Builder().build(),
        )
        val errors = recordError(transport)
        transport.connect()
        assertTrue("Unexpected errors: $errors", errors.isEmpty())
        assertFalse(transport.hasFailed)
        transport.close()
    }

    @Test
    fun mapBluetoothNullOrErrorAndGattServerWrapSecurityException() {
        setBluetoothOn()
        val manager = checkNotNull(context.getSystemService(BluetoothManager::class.java))
        val adapter = checkNotNull(manager.adapter)

        val securityException = SecurityException("missing permission")
        val mapped = DataTransportBle.mapBluetoothNullOrError(adapter, "failed", securityException)
        assertTrue(mapped is BluetoothPermissionException)
        assertSame(securityException, mapped.cause)

        val unsupported = DataTransportBle.mapBluetoothNullOrError(adapter, "advertiser unavailable")
        assertTrue(unsupported is IllegalStateException)

        val gattServer = GattServer(
            context = context,
            bluetoothManager = manager,
            serviceUuid = JavaUuid.randomUUID(),
            encodedEDeviceKeyBytes = null,
            characteristicStateUuid = JavaUuid.randomUUID(),
            characteristicClient2ServerUuid = JavaUuid.randomUUID(),
            characteristicServer2ClientUuid = JavaUuid.randomUUID(),
            characteristicIdentUuid = null,
            characteristicL2CAPUuid = null,
        )
        val serverErrors = mutableListOf<Throwable>()
        gattServer.listener = object : GattServer.Listener {
            override fun onPeerConnected() {}
            override fun onPeerDisconnected() {}
            override fun onMessageReceived(data: ByteArray) {}
            override fun onTransportSpecificSessionTermination() {}
            override fun onError(error: Throwable) {
                serverErrors.add(error)
            }
        }
        gattServer.reportError(securityException)
        assertEquals(1, serverErrors.size)
        assertTrue(serverErrors[0] is BluetoothPermissionException)
        assertSame(securityException, serverErrors[0].cause)
    }

    @Test
    fun qrEngagementHelperReportsBluetoothNotEnabledWithoutThrowing() {
        setBluetoothOff(bleScanAlwaysAvailable = false)
        val errors = mutableListOf<Throwable>()
        val methods = listOf(
            MdocConnectionMethodBle(
                supportsPeripheralServerMode = false,
                supportsCentralClientMode = true,
                peripheralServerModeUuid = null,
                centralClientModeUuid = UUID.randomUUID(),
            )
        )
        val helper = QrEngagementHelper.Builder(
            context,
            eDeviceKeyPub,
            DataTransportOptions.Builder().build(),
            object : QrEngagementHelper.Listener {
                override fun onDeviceConnecting() {}
                override fun onDeviceConnected(transport: DataTransport) {}
                override fun onError(error: Throwable) {
                    errors.add(error)
                }
            },
            directExecutor,
        ).setConnectionMethods(methods).build()
        helper.close()

        assertEquals(1, errors.size)
        assertTrue(errors[0] is BluetoothNotEnabledException)
    }


    @Test
    fun qrEngagementHelperSucceedsWhenBluetoothEnabled() {
        setBluetoothOn()
        val errors = mutableListOf<Throwable>()
        val methods = listOf(
            MdocConnectionMethodBle(
                supportsPeripheralServerMode = false,
                supportsCentralClientMode = true,
                peripheralServerModeUuid = null,
                centralClientModeUuid = UUID.randomUUID(),
            )
        )
        val helper = QrEngagementHelper.Builder(
            context,
            eDeviceKeyPub,
            DataTransportOptions.Builder().build(),
            object : QrEngagementHelper.Listener {
                override fun onDeviceConnecting() {}
                override fun onDeviceConnected(transport: DataTransport) {}
                override fun onError(error: Throwable) {
                    errors.add(error)
                }
            },
            directExecutor,
        ).setConnectionMethods(methods).build()
        assertTrue(helper.deviceEngagementUriEncoded.startsWith("mdoc:"))
        assertTrue(errors.isEmpty())
        helper.close()
    }

    @Test
    fun nfcNegotiatedHandoverReportsBluetoothNotEnabledWithoutSendingHandoverSelect() {
        setBluetoothOff(bleScanAlwaysAvailable = false)
        val errors = mutableListOf<Throwable>()
        var handoverSelectSent = false
        var helper: NfcEngagementHelper? = null
        helper = NfcEngagementHelper.Builder(
            context,
            eDeviceKeyPub,
            DataTransportOptions.Builder().build(),
            object : NfcEngagementHelper.Listener {
                override fun onTwoWayEngagementDetected() {}
                override fun onHandoverSelectMessageSent() {
                    handoverSelectSent = true
                }
                override fun onDeviceConnecting() {}
                override fun onDeviceConnected(transport: DataTransport) {}
                override fun onError(error: Throwable) {
                    errors.add(error)
                    helper?.close()
                }
            },
            directExecutor,
        ).useNegotiatedHandover().build()

        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(
                NfcUtil.createApduApplicationSelect(NfcUtil.AID_FOR_TYPE_4_TAG_NDEF_APPLICATION)
            ),
        )
        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(NfcUtil.createApduSelectFile(NfcUtil.NDEF_FILE_ID)),
        )
        val serviceSelect = NfcUtil.createNdefMessageServiceSelect("urn:nfc:sn:handover")
        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(wrapSingleUpdateBinary(serviceSelect)),
        )
        val bleCm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = false,
            supportsCentralClientMode = true,
            peripheralServerModeUuid = null,
            centralClientModeUuid = UUID.randomUUID(),
        )
        val handoverRequest = NfcUtil.createNdefMessageHandoverRequest(listOf(bleCm), null, null)
        val response = helper.nfcProcessCommandApdu(wrapSingleUpdateBinary(handoverRequest))

        assertArrayEquals(NfcUtil.STATUS_WORD_FILE_NOT_FOUND, response)
        assertFalse(handoverSelectSent)
        assertEquals(1, errors.size)
        assertTrue(errors[0] is BluetoothNotEnabledException)
    }


    @Test
    fun nfcStaticHandoverReportsBluetoothNotEnabledWithoutSendingHandoverSelect() {
        setBluetoothOff(bleScanAlwaysAvailable = false)
        val errors = mutableListOf<Throwable>()
        var handoverSelectSent = false
        val bleCm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = false,
            supportsCentralClientMode = true,
            peripheralServerModeUuid = null,
            centralClientModeUuid = UUID.randomUUID(),
        )
        var helper: NfcEngagementHelper? = null
        helper = NfcEngagementHelper.Builder(
            context,
            eDeviceKeyPub,
            DataTransportOptions.Builder().build(),
            object : NfcEngagementHelper.Listener {
                override fun onTwoWayEngagementDetected() {}
                override fun onHandoverSelectMessageSent() {
                    handoverSelectSent = true
                }
                override fun onDeviceConnecting() {}
                override fun onDeviceConnected(transport: DataTransport) {}
                override fun onError(error: Throwable) {
                    errors.add(error)
                    helper?.close()
                }
            },
            directExecutor,
        ).useStaticHandover(listOf(bleCm)).build()

        assertArrayEquals(
            NfcUtil.STATUS_WORD_OK,
            helper.nfcProcessCommandApdu(
                NfcUtil.createApduApplicationSelect(NfcUtil.AID_FOR_TYPE_4_TAG_NDEF_APPLICATION)
            ),
        )
        val response = helper.nfcProcessCommandApdu(NfcUtil.createApduSelectFile(NfcUtil.NDEF_FILE_ID))

        assertArrayEquals(NfcUtil.STATUS_WORD_FILE_NOT_FOUND, response)
        assertFalse(handoverSelectSent)
        assertEquals(1, errors.size)
        assertTrue(errors[0] is BluetoothNotEnabledException)
    }

    @Test
    fun connectReportsIllegalStateWhenBluetoothManagerUnavailable() {
        val noBluetoothContext = object : ContextWrapper(context) {
            override fun getSystemService(name: String): Any? =
                if (name == Context.BLUETOOTH_SERVICE) null else super.getSystemService(name)
        }
        val cm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = false,
            supportsCentralClientMode = true,
            peripheralServerModeUuid = null,
            centralClientModeUuid = UUID.randomUUID(),
        )
        val transport = DataTransportBle.fromConnectionMethod(
            noBluetoothContext,
            cm,
            DataTransport.Role.MDOC,
            DataTransportOptions.Builder().build(),
        )
        val errors = recordError(transport)
        transport.connect()
        assertEquals(1, errors.size)
        assertTrue(errors[0] is IllegalStateException)
        assertFalse(errors[0] is BluetoothNotEnabledException)
        transport.close()
    }

    @Test
    fun connectAllowsSynchronousCloseInsideOnErrorForServerMode() {
        setBluetoothOn()
        val cm = MdocConnectionMethodBle(
            supportsPeripheralServerMode = true,
            supportsCentralClientMode = false,
            peripheralServerModeUuid = UUID.randomUUID(),
            centralClientModeUuid = null,
        )
        val transport = DataTransportBle.fromConnectionMethod(
            context,
            cm,
            DataTransport.Role.MDOC,
            DataTransportOptions.Builder().build(),
        )
        val errors = mutableListOf<Throwable>()
        transport.setListener(
            object : DataTransport.Listener {
                override fun onConnecting() {}
                override fun onConnected() {}
                override fun onDisconnected() {}
                override fun onMessageReceived() {}
                override fun onTransportSpecificSessionTermination() {}
                override fun onError(error: Throwable) {
                    errors.add(error)
                    transport.close()
                }
            },
            directExecutor,
        )
        transport.connect()
        transport.close()
        // In Robolectric, openGattServer() returns null -> onError fires once without NPE on close().
        if (errors.isNotEmpty()) {
            assertEquals(1, errors.size)
            assertTrue(errors[0] is IllegalStateException)
        }
    }

    private fun wrapSingleUpdateBinary(ndefMessage: ByteArray): ByteArray {
        val payload = byteArrayOf(
            (ndefMessage.size shr 8).toByte(),
            (ndefMessage.size and 0xff).toByte(),
        ) + ndefMessage
        return NfcUtil.createApduUpdateBinary(0, payload)
    }
}
