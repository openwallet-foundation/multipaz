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
 * Converts this Apple Foundation [NSUUID] to a Kotlin [Uuid].
 *
 * @return the corresponding Kotlin [Uuid].
 */
fun NSUUID.toKotlinUuid(): Uuid {
    return Uuid.parseHexDash(this.UUIDString)
}
