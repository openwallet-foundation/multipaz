package org.multipaz.bthci

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.uuid.Uuid

class BleHciUuidTest {

    @Test
    fun littleEndianBytesRoundTrip() {
        val uuid = Uuid.parseHexDash("12345678-9abc-def0-0fed-bca987654321")
        val expectedLe = byteArrayOf(
            0x21, 0x43, 0x65, 0x87.toByte(), 0xa9.toByte(), 0xbc.toByte(), 0xed.toByte(), 0x0f,
            0xf0.toByte(), 0xde.toByte(), 0xbc.toByte(), 0x9a.toByte(), 0x78, 0x56, 0x34, 0x12,
        )
        val actualLe = uuid.toLittleEndianBytes()
        assertContentEquals(expectedLe, actualLe)
        assertEquals(uuid, uuidFromLittleEndianBytes(actualLe))

        val padded = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte()) + actualLe + byteArrayOf(0xDD.toByte())
        assertEquals(uuid, uuidFromLittleEndianBytes(padded, offset = 3))

        val nilLe = Uuid.NIL.toLittleEndianBytes()
        assertContentEquals(ByteArray(Uuid.SIZE_BYTES), nilLe)
        assertEquals(Uuid.NIL, uuidFromLittleEndianBytes(nilLe))
    }

    @Test
    fun uuidFromLittleEndianBytesRejectsInvalidBounds() {
        assertFailsWith<IllegalArgumentException> {
            uuidFromLittleEndianBytes(ByteArray(0))
        }
        assertFailsWith<IllegalArgumentException> {
            uuidFromLittleEndianBytes(ByteArray(Uuid.SIZE_BYTES - 1))
        }
        assertFailsWith<IllegalArgumentException> {
            uuidFromLittleEndianBytes(ByteArray(Uuid.SIZE_BYTES), offset = -1)
        }
        assertFailsWith<IllegalArgumentException> {
            uuidFromLittleEndianBytes(ByteArray(Uuid.SIZE_BYTES), offset = 1)
        }
        assertFailsWith<IllegalArgumentException> {
            uuidFromLittleEndianBytes(ByteArray(Uuid.SIZE_BYTES), offset = Uuid.SIZE_BYTES + 1)
        }
    }
}
