package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isEmpty

/**
 * Convert the Serial number represented as a big endian byte string from base256 unsigned integer
 * to the requested base (Base-10 by default) unsigned integer number. Required to display very long
 * serial numbers discovered in some certificates as a numeric string value in the UI.
 *
 * @param base the radix to use for formatting, defaults to `10`.
 * @return the unsigned integer formatted in [base], or `""` if the [ByteString] is empty.
 */
fun ByteString.unsignedBigIntToString(base: Int = 10): String {
    if (this.isEmpty()) {
        return ""
    }

    val digits = mutableListOf<Long>()

    for (idx in 0 until size) {
        var carry = this[idx].toUByte().toLong()
        var i = 0
        while (carry > 0 || i < digits.size) {
            val product = if (i < digits.size) digits[i] * 256 + carry else carry
            if (i < digits.size) {
                digits[i] = product % base
            } else {
                digits.add(product % base)
            }
            carry = product / base
            i++
        }
    }

    return if (digits.isEmpty()) {
        "0"
    } else {
        digits.reversed().joinToString("") { it.toString(base) }
    }
}

