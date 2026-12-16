package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import org.multipaz.util.toHex
import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals

class ASN1TestsJvm {

    // Checks that DER encoding routines for Longs behave as expected, that is, that they
    // are encoded the same way as Java's BigInteger.
    //
    @Test
    fun testLongEncodeDecode() {
        val values = listOf(0L, 1L, 2L, 0xffL, 0x100L, 0x101L, 0xffffL, 0x10000L, 0x10001L, Long.MAX_VALUE) +
            listOf(-1L, -2L, -0xffL, -0x100L, -0x101L, -0xffffL, -0x10000L, -0x10001L, Long.MIN_VALUE)
        for (n in values) {
            val bi = BigInteger.valueOf(n)
            val encoded = n.derEncodeToByteString()
            assertEquals(ByteString(bi.toByteArray()).toHex(), encoded.toHex())
            val decodedN = encoded.derDecodeAsLong()
            assertEquals(n, decodedN)
        }
    }
}