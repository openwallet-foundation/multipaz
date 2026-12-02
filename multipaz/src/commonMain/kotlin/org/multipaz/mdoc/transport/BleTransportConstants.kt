package org.multipaz.mdoc.transport

import kotlin.time.Duration.Companion.seconds

// Various constants used for Bluetooth Low Energy as used in ISO/IEC 18013-5:2021
internal object BleTransportConstants {

    // This indicates that the mdoc reader may/will begin
    // transmission (see ISO/IEC 18013-5:2021 Table 13).
    const val STATE_CHARACTERISTIC_START = 0x01

    // Signal to finish/terminate transaction (see ISO/IEC 18013-5:2021 Table 13)..
    const val STATE_CHARACTERISTIC_END = 0x02

    const val MAX_GATT_MESSAGE_BYTES = 16 * 1024 * 1024
    const val MAX_INCOMING_MESSAGES = 64
    const val MAX_QUEUED_INCOMING_BYTES = 16 * 1024 * 1024L
    val DEFAULT_PARTIAL_GATT_MESSAGE_TIMEOUT = 30.seconds
}
