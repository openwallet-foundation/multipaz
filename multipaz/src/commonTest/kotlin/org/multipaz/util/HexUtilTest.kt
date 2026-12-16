package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class HexUtilTest {

    @Test
    fun toHex() {
        assertEquals("", HexUtil.toHex(ByteString()))
        assertEquals(
            "00ff13ab0b",
            HexUtil.toHex(ByteString(0x00, 0xff.toByte(), 0x13, 0xAB.toByte(), 0x0B))
        )
    }

    @Test
    fun toHexDecodeAsString() {
        assertEquals(
            " (\"\")",
            HexUtil.toHex(
                ByteString(),
                byteDivider = " ",
                decodeAsString = true
            )
        )
        assertEquals(
            "00 ff 13 ab 0b 41 42 43 (\".�.�.ABC\")",
            HexUtil.toHex(
                ByteString(0x00, 0xff.toByte(), 0x13, 0xab.toByte(), 0x0b, 0x41, 0x42, 0x43),
                byteDivider = " ",
                decodeAsString = true
            )
        )
    }

    @Test
    fun fromHex() {
        assertEquals(ByteString(), HexUtil.fromHex(""))
        assertEquals(
            ByteString(0x00, 0xFF.toByte(), 0x13, 0xAB.toByte(), 0x0B),
            HexUtil.fromHex("00ff13ab0b")
        )
        assertEquals(
            ByteString(0x00, 0xFF.toByte(), 0x13, 0xAB.toByte(), 0x0B),
            HexUtil.fromHex("00FF13AB0B")
        )
    }

    @Test
    fun toHexFromHexRoundTrip() {
        val random = Random(31337) // deterministic but arbitrary
        for (numBytes in intArrayOf(0, 1, 2, 10, 50000)) {
            val bytes = ByteArray(numBytes)
            random.nextBytes(bytes)
            val byteString = ByteString(bytes)
            assertEquals(byteString, HexUtil.fromHex(HexUtil.toHex(byteString)))
        }
    }

    @Test
    fun fromHexThrows() {
        assertFailsWith(IllegalArgumentException::class) { HexUtil.fromHex("0") }
        assertFailsWith(IllegalArgumentException::class) { HexUtil.fromHex("XX") }
    }

    @Test
    fun extensions() {
        assertEquals(
            "deadbeef".fromHex(),
            ByteString(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte())
        )
        assertEquals(
            ByteString(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte()).toHex(),
            "deadbeef"
        )
    }

}