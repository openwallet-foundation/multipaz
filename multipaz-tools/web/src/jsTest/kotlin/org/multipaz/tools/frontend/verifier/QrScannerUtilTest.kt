package org.multipaz.tools.frontend.verifier

import kotlinx.browser.document
import kotlinx.coroutines.test.runTest
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.connectionmethod.BlePeripheralAddress
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.util.UUID
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.w3c.dom.CanvasRenderingContext2D
import org.w3c.dom.HTMLCanvasElement
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class QrScannerUtilTest {

    @Test
    fun testParseDeviceEngagementQrValidAndDualRole() = runTest {
        val uuid1 = UUID.fromString("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        val eDeviceKeyP256 = Crypto.createEcPrivateKey(EcCurve.P256)
        val deV10 = buildDeviceEngagement(
            eDeviceKey = eDeviceKeyP256.publicKey,
            version = "1.0",
        ) {
            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = uuid1))
        }
        val encodedV10 = Cbor.encode(deV10.toDataItem(MdocEngagementType.DEVICE_QR))
        val parsedUri = parseDeviceEngagementQrInput("  mdoc:${encodedV10.toBase64Url()} \n ")
        assertEquals("1.0", parsedUri.deviceEngagement.version)
        assertEquals(EcCurve.P256, parsedUri.deviceEngagement.eDeviceKey.curve)
        assertContentEquals(encodedV10, parsedUri.encodedDeviceEngagement)
        assertEquals(uuid1, parsedUri.gattPeripheral?.uuid)
        assertNull(parsedUri.unsupportedReason)

        // v1.1 dual-role P-384 DeviceEngagement in raw hex (GattCentral + DirectL2capPeripheral + GattPeripheral)
        val uuid2 = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val centralUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val addr = BlePeripheralAddress.fromEncoded("28128b37282801".fromHex())
        val eDeviceKeyP384 = Crypto.createEcPrivateKey(EcCurve.P384)
        val deV11 = buildDeviceEngagement(
            eDeviceKey = eDeviceKeyP384.publicKey,
            version = "1.1",
        ) {
            addConnectionMethod(MdocConnectionMethod.Ble.DirectL2capPeripheral(uuid = uuid2, psm = 128))
            addConnectionMethod(MdocConnectionMethod.Ble.GattCentral(uuid = centralUuid))
            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = uuid2, peripheralAddress = addr))
            addCapability(Capability.READER_AUTH_ALL_SUPPORT, Simple.TRUE)
        }
        val encodedV11 = Cbor.encode(deV11.toDataItem(MdocEngagementType.DEVICE_QR))
        val parsedHex = parseDeviceEngagementQrInput(encodedV11.toHex())
        assertEquals("1.1", parsedHex.deviceEngagement.version)
        assertEquals(EcCurve.P384, parsedHex.deviceEngagement.eDeviceKey.curve)
        assertContentEquals(encodedV11, parsedHex.encodedDeviceEngagement)
        assertEquals(uuid2, parsedHex.gattPeripheral?.uuid)
        assertEquals(addr, parsedHex.gattPeripheral?.peripheralAddress)
        assertNull(parsedHex.unsupportedReason)
    }

    @Test
    fun testParseDeviceEngagementQrRejectsInvalidAndReportsUnsupported() = runTest {
        assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput("")
        }
        assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput("   \n\t ")
        }
        val annexAErr = assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput("mdoc://AAAA")
        }
        assertTrue(annexAErr.message.orEmpty().contains("Annex A"))

        assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput("mdoc:!!!")
        }
        assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput("not-a-valid-qr-payload")
        }
        assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput("ff")
        }

        val centralUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deCentralOnly = buildDeviceEngagement(eDeviceKey = eDeviceKey.publicKey) {
            addConnectionMethod(MdocConnectionMethod.Ble.GattCentral(uuid = centralUuid))
        }
        val encodedCentralOnly = Cbor.encode(deCentralOnly.toDataItem(MdocEngagementType.DEVICE_QR))
        val parsedUnsupported = parseDeviceEngagementQrInput("mdoc:${encodedCentralOnly.toBase64Url()}")
        assertNull(parsedUnsupported.gattPeripheral)
        val reason = parsedUnsupported.unsupportedReason
        assertNotNull(reason)
        assertTrue(reason.contains("GattPeripheral"), "Expected GattPeripheral in: $reason")
        assertTrue(reason.contains("ble:gatt_central"), "Expected ble:gatt_central in: $reason")
    }

    @Test
    fun testJsQrDecodesRenderedDeviceEngagementQrCanvas() = runTest {
        val serviceUuid = UUID.fromString("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val de = buildDeviceEngagement(eDeviceKey = eDeviceKey.publicKey) {
            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid))
        }
        val encodedDe = Cbor.encode(de.toDataItem(MdocEngagementType.DEVICE_QR))
        val uri = "mdoc:${encodedDe.toBase64Url()}"

        val qr = QrMatrix.encodeByteMode(uri)
        val scale = 4
        val quiet = 4
        val totalModules = qr.size + quiet * 2
        val totalPx = totalModules * scale

        val canvas = document.createElement("canvas") as HTMLCanvasElement
        canvas.width = totalPx
        canvas.height = totalPx
        val ctx = canvas.getContext("2d") as CanvasRenderingContext2D
        ctx.fillStyle = "#ffffff"
        ctx.fillRect(0.0, 0.0, totalPx.toDouble(), totalPx.toDouble())
        ctx.fillStyle = "#000000"
        for (y in 0 until qr.size) {
            for (x in 0 until qr.size) {
                if (qr.get(x, y)) {
                    ctx.fillRect(
                        ((x + quiet) * scale).toDouble(),
                        ((y + quiet) * scale).toDouble(),
                        scale.toDouble(),
                        scale.toDouble(),
                    )
                }
            }
        }

        val imgData = ctx.getImageData(0.0, 0.0, totalPx.toDouble(), totalPx.toDouble())
        val decodedUri = decodeQrFromImageData(imgData.data, totalPx, totalPx)
        assertNotNull(decodedUri)
        assertEquals(uri, decodedUri)

        val parsed = parseDeviceEngagementQrInput(decodedUri)
        assertContentEquals(encodedDe, parsed.encodedDeviceEngagement)
        assertEquals(serviceUuid, parsed.gattPeripheral?.uuid)
        assertNull(parsed.unsupportedReason)
    }
}
