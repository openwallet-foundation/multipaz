package org.multipaz.util

import platform.Foundation.NSUUID

// TODO: this could probably be faster if we use blobs instead of strings.

/**
 * Converts this [UUID] to an Apple Foundation [NSUUID].
 *
 * @return the corresponding Foundation [NSUUID].
 */
fun UUID.toNSUUID(): NSUUID {
    return NSUUID(this.toString())
}

/**
 * Converts an Apple Foundation [NSUUID] to a Multipaz [UUID].
 *
 * @param nsUUID the Foundation UUID instance to convert.
 * @return the corresponding Multipaz [UUID].
 */
fun UUID.Companion.fromNSUUID(nsUUID: NSUUID): UUID {
    return UUID.fromString(nsUUID.UUIDString)
}
