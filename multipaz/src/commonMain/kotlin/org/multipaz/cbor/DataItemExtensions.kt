package org.multipaz.cbor

import kotlin.time.Instant
import kotlinx.datetime.LocalDate
import kotlinx.datetime.toInstant
import kotlinx.io.bytestring.ByteString

/**
 * Extension to get a [Tstr] data item for the value.
 *
 * @return a [Tstr] containing this string.
 */
fun String.toDataItem(): Tstr = Tstr(this)

/**
 * Extension to get a [Bstr] data item for the value.
 *
 * @return a [Bstr] containing these bytes.
 */
fun ByteString.toDataItem(): Bstr = Bstr(this)

/**
 * Extension to get a [CborInt] data item for the value.
 *
 * @return a [CborInt] representing this byte value.
 */
fun Byte.toDataItem(): CborInt = this.toLong().toDataItem()

/**
 * Extension to get a [CborInt] data item for the value.
 *
 * @return a [CborInt] representing this short value.
 */
fun Short.toDataItem(): CborInt = this.toLong().toDataItem()

/**
 * Extension to get a [CborInt] data item for the value.
 *
 * @return a [CborInt] representing this integer value.
 */
fun Int.toDataItem(): CborInt = this.toLong().toDataItem()

/**
 * Extension to get a [CborInt] data item for the value.
 *
 * @return a [CborInt] ([Uint] if non-negative, [Nint] if negative) representing this value.
 */
fun Long.toDataItem(): CborInt = if (this >= 0) {
        Uint(toULong())
    } else {
        Nint((-this).toULong())
    }

/**
 * Extension to get a [Simple] data item for the value.
 *
 * @return [Simple.TRUE] if `true`, or [Simple.FALSE] if `false`.
 */
fun Boolean.toDataItem(): Simple = if (this) {
        Simple.TRUE
    } else {
        Simple.FALSE
    }

/**
 * Extension to get a [CborFloat] data item for the value.
 *
 * @return a [CborFloat] representing this float value.
 */
fun Float.toDataItem(): CborFloat = CborFloat(this)

/**
 * Extension to get a [CborDouble] data item for the value.
 *
 * @return a [CborDouble] representing this double value.
 */
fun Double.toDataItem(): CborDouble = CborDouble(this)

/**
 * Extension to get a date-time string data item for a point in time.
 *
 * @return a [Tagged] [Tstr] with tag [Tagged.DATE_TIME_STRING].
 */
fun Instant.toDataItemDateTimeString(): DataItem = Tagged(Tagged.DATE_TIME_STRING, Tstr(this.toString()))

/**
 * Extension to get a date-time string data item for a point in time.
 *
 * The value of the [Long] is interpreted as number of milliseconds since the Epoch.
 *
 * @return a [Tagged] [Tstr] with tag [Tagged.DATE_TIME_STRING].
 */
fun Long.toDataItemDateTimeString(): DataItem {
        val instant = Instant.fromEpochMilliseconds(this)
        return Tagged(Tagged.DATE_TIME_STRING, Tstr(instant.toString()))
    }

/**
 * Extension to get a date-time string data item for a RFC 3339-formatted string representing a
 * point in time.
 *
 * @return a [Tagged] [Tstr] with tag [Tagged.DATE_TIME_STRING].
 */
fun String.toDataItemDateTimeString(): DataItem = Instant.parse(this).toDataItemDateTimeString()

/**
 * Extension to get a full-date data item as specified in RFC 8943.
 *
 * The tagged text string is represented as specified by the RFC 3339 full-date production.
 *
 * @return a [Tagged] [Tstr] with tag [Tagged.FULL_DATE_STRING].
 */
fun LocalDate.toDataItemFullDate(): DataItem = Tagged(Tagged.FULL_DATE_STRING, Tstr(this.toString()))
