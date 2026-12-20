package org.multipaz.util

import platform.Foundation.NSUUID
import kotlin.uuid.Uuid

// TODO: this could probably be faster if we use blobs instead of strings.

/**
 * Converts this [Uuid] to an Apple Foundation [NSUUID].
 *
 * @return the corresponding Foundation [NSUUID].
 */
fun Uuid.toNSUUID(): NSUUID {
    return NSUUID(this.toHexDashString())
}

/**
 * Converts an Apple Foundation [NSUUID] to a Kotlin [Uuid].
 *
 * @param nsUUID the Foundation UUID instance to convert.
 * @return the corresponding Kotlin [Uuid].
 */
fun Uuid.Companion.fromNSUUID(nsUUID: NSUUID): Uuid {
    return Uuid.parseHexDash(nsUUID.UUIDString)
}
