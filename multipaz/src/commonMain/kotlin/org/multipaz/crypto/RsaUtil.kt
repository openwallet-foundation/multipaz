package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isNotEmpty
import org.multipaz.asn1.ASN1Integer
import org.multipaz.util.withUnsafeByteArray

internal fun stripLeadingZero(bytes: ByteArray): ByteArray {
    return if (bytes.size > 1 && bytes[0] == 0.toByte()) {
        bytes.copyOfRange(1, bytes.size)
    } else {
        bytes
    }
}

internal fun stripLeadingZero(bytes: ByteString): ByteString {
    return if (bytes.size > 1 && bytes[0] == 0.toByte()) {
        bytes.substring(1, bytes.size)
    } else {
        bytes
    }
}

internal fun toPositiveAsn1Integer(bytes: ByteArray): ASN1Integer {
    val stripped = stripLeadingZero(bytes)
    return if (stripped.isNotEmpty() && (stripped[0].toInt() and 0x80) != 0) {
        ASN1Integer(byteArrayOf(0x00) + stripped)
    } else {
        ASN1Integer(stripped)
    }
}

internal fun toPositiveAsn1Integer(bytes: ByteString): ASN1Integer {
    val stripped = stripLeadingZero(bytes)
    return if (stripped.isNotEmpty() && (stripped[0].toInt() and 0x80) != 0) {
        stripped.withUnsafeByteArray { ASN1Integer(byteArrayOf(0x00) + it) }
    } else {
        ASN1Integer(stripped.toByteArray())
    }
}
