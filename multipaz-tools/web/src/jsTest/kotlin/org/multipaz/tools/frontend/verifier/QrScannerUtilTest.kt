package org.multipaz.tools.frontend.verifier

import kotlinx.browser.document
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.mdoc.connectionmethod.BlePeripheralAddress
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.util.UUID
import org.multipaz.util.fromHex
import org.multipaz.util.fromHexByteString
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.w3c.dom.CanvasRenderingContext2D
import org.w3c.dom.HTMLCanvasElement
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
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
        val parsedUri = parseDeviceEngagementQrInput("  mdoc:${encodedV10.toByteArray().toBase64Url()} \n ")
        assertEquals("1.0", parsedUri.deviceEngagement.version)
        assertEquals(EcCurve.P256, parsedUri.deviceEngagement.eDeviceKey.curve)
        assertEquals(encodedV10, parsedUri.encodedDeviceEngagement)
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
        assertEquals(encodedV11, parsedHex.encodedDeviceEngagement)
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

        for (readerQrUri in listOf("mdocreader:AAAA", "MDOCREADER:AAAA")) {
            val readerQrErr = assertFailsWith<IllegalArgumentException> {
                parseDeviceEngagementQrInput(readerQrUri)
            }
            assertTrue(
                readerQrErr.message.orEmpty().contains("Reader QR"),
                "Expected 'Reader QR' in error message for $readerQrUri, got: ${readerQrErr.message}",
            )
        }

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
        val parsedUnsupported = parseDeviceEngagementQrInput("mdoc:${encodedCentralOnly.toByteArray().toBase64Url()}")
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
        val uri = "mdoc:${encodedDe.toByteArray().toBase64Url()}"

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
        assertEquals(encodedDe, parsed.encodedDeviceEngagement)
        assertEquals(serviceUuid, parsed.gattPeripheral?.uuid)
        assertNull(parsed.unsupportedReason)
    }

    @Test
    fun testQrImageValidationAndInputBounds() = runTest {
        validateQrImageFileMetadata(sizeBytes = 1024L, mimeType = "image/png")
        validateQrImageFileMetadata(sizeBytes = MAX_QR_IMAGE_FILE_BYTES, mimeType = "image/jpeg")
        validateQrImageFileMetadata(sizeBytes = 512L, mimeType = "image/webp")

        assertFailsWith<IllegalArgumentException> {
            validateQrImageFileMetadata(sizeBytes = 0L, mimeType = "image/png")
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageFileMetadata(sizeBytes = MAX_QR_IMAGE_FILE_BYTES + 1L, mimeType = "image/png")
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageFileMetadata(sizeBytes = 256L, mimeType = "image/svg+xml")
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageFileMetadata(sizeBytes = 256L, mimeType = "application/pdf")
        }

        validateQrImageDimensions(1920, 1080)
        validateQrImageDimensions(4096, 4096)

        assertFailsWith<IllegalArgumentException> {
            validateQrImageDimensions(0, 100)
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageDimensions(100, 0)
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageDimensions(MAX_QR_IMAGE_DIMENSION + 1, 100)
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageDimensions(100, MAX_QR_IMAGE_DIMENSION + 1)
        }
        assertFailsWith<IllegalArgumentException> {
            validateQrImageDimensions(6000, 6000)
        }

        val oversizedQr = "mdoc:" + "A".repeat(MAX_QR_INPUT_LENGTH)
        assertFailsWith<IllegalArgumentException> {
            parseDeviceEngagementQrInput(oversizedQr)
        }
    }

    @Test
    fun testSessionEncryptionAlgorithmOptionsAndWebCryptoRoundTrips() = runTest {
        val options = getSessionEncryptionAlgorithmOptions()
        assertEquals(
            EcCurve.entries.filter { it.supportsKeyAgreement }.map { it.name }.toSet(),
            options.map { it.curve.name }.toSet(),
        )
        val supportedCurves = options.filter { it.browserSupported }.map { it.curve }.toSet()
        assertTrue(EcCurve.P256 in supportedCurves)
        assertTrue(EcCurve.P384 in supportedCurves)
        assertTrue(EcCurve.P521 in supportedCurves)
        assertTrue(EcCurve.X25519 in supportedCurves)

        val brainpoolOpt = options.first { it.curve == EcCurve.BRAINPOOLP256R1 }
        assertFalse(brainpoolOpt.browserSupported)
        val x448Opt = options.first { it.curve == EcCurve.X448 }
        assertFalse(x448Opt.browserSupported)

        val serviceUuid = UUID.fromString("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        for (opt in options.filter { it.browserSupported }) {
            val curve = opt.curve
            val eReaderKey = Crypto.createEcPrivateKey(curve)
            val eDeviceKey = Crypto.createEcPrivateKey(curve)
            val re = buildReaderEngagement(eReaderKey = eReaderKey.publicKey, version = "1.1") {
                addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid))
            }
            val de = buildDeviceEngagement(eDeviceKey = eDeviceKey.publicKey) {
                addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid))
            }
            val encodedDe = Cbor.encode(de.toDataItem(MdocEngagementType.DEVICE_QR))
            val encodedEReaderKey = Cbor.encode(re.eReaderKey!!.toCoseKey().toDataItem())
            val transcript = buildCborArray {
                add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedDe)))
                add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedEReaderKey)))
                add(Simple.NULL)
            }
            val encodedTranscript = Cbor.encode(transcript)

            AsymmetricKey.anonymous(
                eReaderKey,
                eReaderKey.curve.defaultKeyAgreementAlgorithm,
            ).keyAgreement(eDeviceKey.publicKey).use { shared ->
                assertTrue(shared.isNotEmpty(), "Expected shared secret for ${curve.name}")
            }

            val readerSession = SessionEncryption(
                role = MdocRole.MDOC_READER,
                eSelfKey = eReaderKey,
                remotePublicKey = eDeviceKey.publicKey,
                encodedSessionTranscript = encodedTranscript.toByteArray(),
            )
            val deviceSession = SessionEncryption(
                role = MdocRole.MDOC,
                eSelfKey = eDeviceKey,
                remotePublicKey = eReaderKey.publicKey,
                encodedSessionTranscript = encodedTranscript.toByteArray(),
            )

            val requestBytes = "req-${curve.name}".encodeToByteArray()
            val encryptedReq = readerSession.encryptMessage(requestBytes, statusCode = null)
            val (decryptedReq, reqStatus) = deviceSession.decryptMessage(encryptedReq)
            assertNull(reqStatus)
            assertNotNull(decryptedReq)
            assertContentEquals(requestBytes, decryptedReq)

            val responseBytes = "resp-${curve.name}".encodeToByteArray()
            val encryptedResp = deviceSession.encryptMessage(responseBytes, statusCode = null)
            val (decryptedResp, respStatus) = readerSession.decryptMessage(encryptedResp)
            assertNull(respStatus)
            assertNotNull(decryptedResp)
            assertContentEquals(responseBytes, decryptedResp)

            readerSession.close()
            deviceSession.close()
        }
    }

    @Test
    fun testParseDeviceEngagementQrSupportsX25519AndReportsUnsupportedCurve() = runTest {
        val serviceUuid = UUID.fromString("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")

        val x25519Key = Crypto.createEcPrivateKey(EcCurve.X25519)
        val x25519De = buildDeviceEngagement(eDeviceKey = x25519Key.publicKey) {
            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid))
        }
        val x25519Encoded = Cbor.encode(x25519De.toDataItem(MdocEngagementType.DEVICE_QR))
        val parsedX25519 = parseDeviceEngagementQrInput("mdoc:${x25519Encoded.toByteArray().toBase64Url()}")
        assertEquals(EcCurve.X25519, parsedX25519.deviceEngagement.eDeviceKey.curve)
        assertNull(parsedX25519.unsupportedReason)

        val brainpoolPub = EcPublicKeyDoubleCoordinate(
            curve = EcCurve.BRAINPOOLP256R1,
            x = "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262".fromHexByteString(),
            y = "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997".fromHexByteString(),
        )
        val brainpoolDe = buildDeviceEngagement(eDeviceKey = brainpoolPub) {
            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid))
        }
        val brainpoolEncoded = Cbor.encode(brainpoolDe.toDataItem(MdocEngagementType.DEVICE_QR))
        val parsedBrainpool = parseDeviceEngagementQrInput("mdoc:${brainpoolEncoded.toByteArray().toBase64Url()}")
        assertEquals(EcCurve.BRAINPOOLP256R1, parsedBrainpool.deviceEngagement.eDeviceKey.curve)
        val reason = parsedBrainpool.unsupportedReason
        assertNotNull(reason)
        assertTrue(reason.contains("brainpoolP256r1"), "Expected brainpoolP256r1 in: $reason")
        assertTrue(reason.contains("not supported by Web Crypto"), "Expected Web Crypto message in: $reason")
    }
}
