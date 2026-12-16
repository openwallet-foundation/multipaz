package org.multipaz.mdoc.engagement

import kotlinx.coroutines.test.runTest
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.TestVectors
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.origininfo.OriginInfoDomain
import org.multipaz.util.UUID
import org.multipaz.util.fromHexByteString
import org.multipaz.util.toHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DeviceEngagementTest {

    @Test
    fun testAgainstVector2021() {
        val encodedDeviceEngagement = TestVectors.ISO_18013_5_ANNEX_D_DEVICE_ENGAGEMENT.fromHexByteString()
        val deviceEngagement = DeviceEngagement.fromDataItem(Cbor.decode(encodedDeviceEngagement))
        assertEquals("1.0", deviceEngagement.version)
        val connectionMethods = deviceEngagement.connectionMethods
        assertEquals(1, connectionMethods.size.toLong())
        assertTrue(connectionMethods[0] is MdocConnectionMethod.Ble.GattCentral)
        val cmBle = connectionMethods[0] as MdocConnectionMethod.Ble.GattCentral
        assertEquals(
            "45efef74-2b2c-4837-a9a3-b0e1d05a6917",
            cmBle.uuid.toString()
        )
        assertEquals(
            TestVectors.ISO_18013_5_ANNEX_D_E_DEVICE_KEY_BYTES,
            deviceEngagement.eDeviceKeyBytes.toByteArray().toHex()
        )
    }

    @Test
    fun testNoConnectionMethodsOrOriginInfos() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deviceEngagement = buildDeviceEngagement(
            eDeviceKey = eDeviceKey.publicKey,
        ) {}
        assertEquals(deviceEngagement.eDeviceKey, eDeviceKey.publicKey)
        assertEquals("1.0", deviceEngagement.version)
        assertEquals(0, deviceEngagement.connectionMethods.size.toLong())
        assertEquals(0, deviceEngagement.originInfos.size.toLong())

        assertEquals(
            deviceEngagement,
            DeviceEngagement.fromDataItem(deviceEngagement.toDataItem())
        )
    }

    @Test
    @Throws(Exception::class)
    fun testDeviceEngagementQrBleCentralClientMode() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val uuid = UUID.randomUUID()
        val deviceEngagement = buildDeviceEngagement(
            eDeviceKey = eDeviceKey.publicKey,
        ) {
            addConnectionMethod(
                MdocConnectionMethod.Ble.GattCentral(uuid = uuid)
            )
        }
        assertEquals("1.0", deviceEngagement.version)

        val parsedDeviceEngagement = DeviceEngagement.fromDataItem(
            deviceEngagement.toDataItem()
        )
        assertEquals(eDeviceKey.publicKey, parsedDeviceEngagement.eDeviceKey)
        assertEquals("1.0", parsedDeviceEngagement.version)
        assertEquals(1, parsedDeviceEngagement.connectionMethods.size)
        val cm = parsedDeviceEngagement.connectionMethods[0] as MdocConnectionMethod.Ble.GattCentral
        assertEquals(uuid, cm.uuid)
        assertEquals(0, parsedDeviceEngagement.originInfos.size)

        assertEquals(
            deviceEngagement,
            DeviceEngagement.fromDataItem(deviceEngagement.toDataItem())
        )
    }

    @Test
    fun checkOriginInfos() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        assertEquals(
            "DeviceEngagement version must be 1.1 or higher when originInfos or capabilities are non-empty",
            assertFailsWith(IllegalStateException::class) {
                buildDeviceEngagement(
                    version = "1.0",
                    eDeviceKey = eDeviceKey.publicKey,
                ) {
                    addOriginInfo(OriginInfoDomain("www.example.com"))
                }
            }.message
        )

        val deviceEngagement = buildDeviceEngagement(
            eDeviceKey = eDeviceKey.publicKey,
        ) {
            addOriginInfo(OriginInfoDomain("www.example.com"))
        }
        assertEquals("1.1", deviceEngagement.version)
        assertEquals(1, deviceEngagement.originInfos.size)
        assertEquals(OriginInfoDomain("www.example.com"), deviceEngagement.originInfos[0])

        assertEquals(
            deviceEngagement,
            DeviceEngagement.fromDataItem(deviceEngagement.toDataItem())
        )
    }

    @Test
    fun checkCapabilities() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        assertEquals(
            "DeviceEngagement version must be 1.1 or higher when originInfos or capabilities are non-empty",
            assertFailsWith(IllegalStateException::class) {
                buildDeviceEngagement(
                    version = "1.0",
                    eDeviceKey = eDeviceKey.publicKey,
                ) {
                    addCapability(Capability.EXTENDED_REQUEST_SUPPORT, Simple.TRUE)
                }
            }.message
        )

        val deviceEngagement = buildDeviceEngagement(
            eDeviceKey = eDeviceKey.publicKey,
        ) {
            addCapability(Capability.EXTENDED_REQUEST_SUPPORT, Simple.TRUE)
        }
        assertEquals("1.1", deviceEngagement.version)
        assertEquals(1, deviceEngagement.capabilities.size)
        assertEquals(
            Simple.TRUE,
            deviceEngagement.capabilities[Capability.EXTENDED_REQUEST_SUPPORT]
        )

        assertEquals(
            deviceEngagement,
            DeviceEngagement.fromDataItem(deviceEngagement.toDataItem())
        )
    }

    @Test
    fun testReaderEngagement() = runTest {
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val bleMethod = MdocConnectionMethod.Ble.GattCentral(
            uuid = UUID.randomUUID()
        )
        val readerEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
            addConnectionMethod(bleMethod)
        }
        assertEquals("1.1", readerEngagement.version)
        assertEquals(eReaderKey.publicKey, readerEngagement.eReaderKey)
        assertEquals(listOf(bleMethod), readerEngagement.connectionMethods)
        assertEquals(
            readerEngagement,
            ReaderEngagement.fromDataItem(readerEngagement.toDataItem())
        )

        // Verify READER_QR context allows reader-provided peripheralModeUuid and DirectL2capCentral
        val centralUuid = UUID.randomUUID()
        val peripheralUuid = UUID.randomUUID()
        val readerQrMethods = listOf(
            MdocConnectionMethod.Ble.DirectL2capCentral(uuid = centralUuid, psm = 128),
            MdocConnectionMethod.Ble.GattCentral(uuid = centralUuid),
            MdocConnectionMethod.Ble.GattPeripheral(uuid = peripheralUuid),
        )
        val readerQrEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {
            readerQrMethods.forEach { addConnectionMethod(it) }
        }
        assertEquals(
            readerQrEngagement,
            ReaderEngagement.fromDataItem(readerQrEngagement.toDataItem(MdocEngagementType.READER_QR))
        )

        // Verify CCE_SELECT rejects multiple connection methods in DeviceEngagement
        val twoMethodDe = buildDeviceEngagement(eDeviceKey = eReaderKey.publicKey) {
            addConnectionMethod(
                MdocConnectionMethod.Ble.GattPeripheral(uuid = UUID.randomUUID())
            )
            addConnectionMethod(
                MdocConnectionMethod.Ble.GattCentral(uuid = UUID.randomUUID())
            )
        }
        assertFailsWith<IllegalArgumentException> {
            twoMethodDe.toDataItem(MdocEngagementType.CCE_SELECT)
        }

        val nfcOnlyReaderEngagement = buildReaderEngagement(eReaderKey = eReaderKey.publicKey) {}
        assertTrue(nfcOnlyReaderEngagement.connectionMethods.isEmpty())
        assertFalse(nfcOnlyReaderEngagement.toDataItem().hasKey(2))
        assertEquals(
            nfcOnlyReaderEngagement,
            ReaderEngagement.fromDataItem(nfcOnlyReaderEngagement.toDataItem())
        )
    }

    @Test
    fun testOtherInfoInDeviceAndReaderEngagement() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

        // 1. DeviceEngagement: positive RFU (3, 4, 7) and negative private (-1, -42) keys round-trip
        val deviceEngagement = buildDeviceEngagement(eDeviceKey = key) {
            addOtherInfo(3L, Tstr("rfu-3"))
            addOtherInfo(4L, 123L.toDataItem())
            addOtherInfo(7L, Simple.TRUE)
            addOtherInfo(-1L, Tstr("ext-neg-1"))
            addOtherInfo(-42L, 99L.toDataItem())
        }
        assertEquals(
            mapOf(
                3L to Tstr("rfu-3"),
                4L to 123L.toDataItem(),
                7L to Simple.TRUE,
                -1L to Tstr("ext-neg-1"),
                -42L to 99L.toDataItem(),
            ),
            deviceEngagement.otherInfo
        )
        assertEquals(
            deviceEngagement,
            DeviceEngagement.fromDataItem(Cbor.decode(Cbor.encode(deviceEngagement.toDataItem())))
        )
        for (reservedKey in listOf(0L, 1L, 2L, 5L, 6L)) {
            assertFailsWith<IllegalArgumentException> {
                buildDeviceEngagement(eDeviceKey = key) {
                    addOtherInfo(reservedKey, Simple.TRUE)
                }
            }
        }

        // 2. ReaderEngagement: positive RFU (3, 10) and negative private (-1, -99) keys round-trip
        val readerEngagement = buildReaderEngagement(eReaderKey = key) {
            addOtherInfo(3L, Tstr("reader-rfu-3"))
            addOtherInfo(10L, 456L.toDataItem())
            addOtherInfo(-1L, Tstr("reader-ext-1"))
            addOtherInfo(-99L, Simple.FALSE)
        }
        assertEquals("1.1", readerEngagement.version)
        assertEquals(
            mapOf(
                3L to Tstr("reader-rfu-3"),
                10L to 456L.toDataItem(),
                -1L to Tstr("reader-ext-1"),
                -99L to Simple.FALSE,
            ),
            readerEngagement.otherInfo
        )
        assertEquals(
            readerEngagement,
            ReaderEngagement.fromDataItem(Cbor.decode(Cbor.encode(readerEngagement.toDataItem())))
        )
        for (reservedKey in listOf(0L, 1L, 2L)) {
            assertFailsWith<IllegalArgumentException> {
                buildReaderEngagement(eReaderKey = key) {
                    addOtherInfo(reservedKey, Simple.TRUE)
                }
            }
        }
    }

    @Test
    fun testFdisEngagementVersionAndCapabilitiesRules() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val secArr = buildDeviceEngagement(eDeviceKey = key) {}.toDataItem()[1L]

        // 1. DeviceEngagement v1.0 rejects key 5 (originInfos) and key 6 (capabilities)
        assertFailsWith<IllegalArgumentException> {
            DeviceEngagement.fromDataItem(
                buildCborMap {
                    put(0L, "1.0")
                    put(1L, secArr)
                    putCborArray(5L) {}
                }
            )
        }
        assertFailsWith<IllegalArgumentException> {
            DeviceEngagement.fromDataItem(
                buildCborMap {
                    put(0L, "1.0")
                    put(1L, secArr)
                    putCborMap(6L) {
                        put(Capability.EXTENDED_REQUEST_SUPPORT.identifier.toLong(), Simple.TRUE)
                    }
                }
            )
        }

        // 2. Empty capabilities map (key 6) rejected on DeviceEngagement
        assertFailsWith<IllegalArgumentException> {
            DeviceEngagement.fromDataItem(
                buildCborMap {
                    put(0L, "1.1")
                    put(1L, secArr)
                    putCborMap(6L) {}
                }
            )
        }

        // 3. READER_AUTH_ALL_SUPPORT != Simple.TRUE rejected
        assertFailsWith<IllegalArgumentException> {
            buildDeviceEngagement(eDeviceKey = key) {
                addCapability(Capability.READER_AUTH_ALL_SUPPORT, Simple.FALSE)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            buildDeviceEngagement(eDeviceKey = key) {
                addCapability(Capability.READER_AUTH_ALL_SUPPORT, 1.toDataItem())
            }
        }

        // 4. Version "1.10" compares >= "1.1" (mdocVersionCompareTo, not lexicographic)
        val de110 = DeviceEngagement.fromDataItem(
            buildCborMap {
                put(0L, "1.10")
                put(1L, secArr)
                putCborArray(5L) {}
                putCborMap(6L) {
                    put(Capability.READER_AUTH_ALL_SUPPORT.identifier.toLong(), Simple.TRUE)
                }
            }
        )
        assertEquals("1.10", de110.version)
        assertEquals(Simple.TRUE, de110.capabilities[Capability.READER_AUTH_ALL_SUPPORT])

        val re110 = buildReaderEngagement(eReaderKey = key, version = "1.10") {}
        assertEquals("1.10", re110.withCceDetails(key, emptyList()).version)
    }

}