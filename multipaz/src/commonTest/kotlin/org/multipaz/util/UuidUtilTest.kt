package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.uuid.Uuid

class UuidUtilTest {

    @Test
    fun toByteStringIsBigEndian() {
        val uuid = Uuid.parseHexDash("12345678-9abc-def0-0fed-bca987654321")
        assertEquals(
            ByteString(
                0x12, 0x34, 0x56, 0x78, 0x9a.toByte(), 0xbc.toByte(), 0xde.toByte(), 0xf0.toByte(),
                0x0f, 0xed.toByte(), 0xbc.toByte(), 0xa9.toByte(), 0x87.toByte(), 0x65, 0x43, 0x21
            ),
            uuid.toByteString()
        )
    }

    @Test
    fun byteStringRoundTrip() {
        val uuid = Uuid.fromULongs(0x123456789abcdef0UL, 0x0fedbca987654321UL)
        assertEquals(uuid, Uuid.fromByteString(uuid.toByteString()))
    }

    @Test
    fun nilByteStringRoundTrip() {
        val nilBytes = ByteString(ByteArray(Uuid.SIZE_BYTES))
        assertEquals(nilBytes, Uuid.NIL.toByteString())
        assertEquals(Uuid.NIL, Uuid.fromByteString(nilBytes))
    }

    @Test
    fun fromByteStringRejectsWrongLength() {
        assertFailsWith<IllegalArgumentException> {
            Uuid.fromByteString(ByteString())
        }
        assertFailsWith<IllegalArgumentException> {
            Uuid.fromByteString(ByteString(ByteArray(Uuid.SIZE_BYTES - 1)))
        }
        assertFailsWith<IllegalArgumentException> {
            Uuid.fromByteString(ByteString(ByteArray(Uuid.SIZE_BYTES + 1)))
        }
    }
}
