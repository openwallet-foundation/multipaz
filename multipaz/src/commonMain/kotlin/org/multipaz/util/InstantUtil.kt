package org.multipaz.util

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import org.multipaz.cbor.CborDouble
import org.multipaz.cbor.CborFloat
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Uint
import kotlin.math.floor
import kotlin.math.roundToLong
import kotlin.time.Instant

/**
 * Returns a new [Instant] with the fractional part of seconds removed.
 *
 * @return a new [Instant] truncated to whole seconds.
 */
fun Instant.truncateToWholeSeconds() = Instant.fromEpochSeconds(this.epochSeconds)

private fun epochSecondsInstantOrNull(epochSeconds: Long, nanos: Long = 0): Instant? {
    return try {
        Instant.fromEpochSeconds(epochSeconds, nanos)
    } catch (_: IllegalArgumentException) {
        null
    }
}

private fun doubleToNumericDateInstantOrNull(doubleVal: Double): Instant? {
    if (!doubleVal.isFinite() || doubleVal < Long.MIN_VALUE.toDouble() || doubleVal > Long.MAX_VALUE.toDouble()) {
        return null
    }
    val wholeSeconds = floor(doubleVal).toLong()
    val nanos = ((doubleVal - wholeSeconds) * 1_000_000_000.0).roundToLong()
    return epochSecondsInstantOrNull(wholeSeconds, nanos)
}

/**
 * Parses a JSON numeric date according to RFC 7519 Section 2 (`NumericDate`), supporting both
 * integer and floating-point / scientific-notation JSON numbers.
 *
 * @throws IllegalStateException if the element is not a valid JSON number (e.g. a string or object)
 *   or is out of range.
 */
internal fun JsonElement.toNumericDateInstant(claimName: String): Instant {
    if (this is JsonNull) {
        throw IllegalStateException("Invalid '$claimName' claim: expected JSON number, got null")
    }
    val primitive = this as? JsonPrimitive
        ?: throw IllegalStateException("Invalid '$claimName' claim: expected JSON number")
    if (primitive.isString) {
        throw IllegalStateException("Invalid '$claimName' claim: expected JSON number, got string")
    }
    primitive.longOrNull?.let {
        return epochSecondsInstantOrNull(it)
            ?: throw IllegalStateException("Invalid '$claimName' claim: out of range")
    }
    val doubleVal = primitive.doubleOrNull
        ?: throw IllegalStateException("Invalid '$claimName' claim: not a valid number")
    return doubleToNumericDateInstantOrNull(doubleVal)
        ?: throw IllegalStateException("Invalid '$claimName' claim: out of range")
}

/**
 * Parses a JSON numeric date according to RFC 7519 Section 2 (`NumericDate`), returning `null`
 * if the primitive is a string, not a valid finite number, or out of range.
 */
internal fun JsonPrimitive.numericDateInstantOrNull(): Instant? {
    if (isString) return null
    longOrNull?.let { return epochSecondsInstantOrNull(it) }
    val doubleVal = doubleOrNull ?: return null
    return doubleToNumericDateInstantOrNull(doubleVal)
}

/**
 * Parses a CBOR numeric date according to RFC 8392 Section 2 (`NumericDate`), supporting both
 * integer (`Uint` / `Nint`) and floating-point (`CborFloat` / `CborDouble`) CBOR numbers.
 *
 * @throws IllegalArgumentException if the item is not a valid CBOR numeric date or is out of range.
 */
internal fun DataItem.toNumericDateInstant(claimName: String): Instant {
    return when (this) {
        is Uint -> {
            if (value > Long.MAX_VALUE.toULong()) {
                throw IllegalArgumentException("Invalid '$claimName' claim: out of range")
            }
            epochSecondsInstantOrNull(value.toLong())
                ?: throw IllegalArgumentException("Invalid '$claimName' claim: out of range")
        }
        is Nint -> {
            if (value > Long.MAX_VALUE.toULong()) {
                throw IllegalArgumentException("Invalid '$claimName' claim: out of range")
            }
            epochSecondsInstantOrNull(-(value.toLong()))
                ?: throw IllegalArgumentException("Invalid '$claimName' claim: out of range")
        }
        is CborFloat -> {
            doubleToNumericDateInstantOrNull(value.toDouble())
                ?: throw IllegalArgumentException("Invalid '$claimName' claim: out of range")
        }
        is CborDouble -> {
            doubleToNumericDateInstantOrNull(value)
                ?: throw IllegalArgumentException("Invalid '$claimName' claim: out of range")
        }
        else -> throw IllegalArgumentException(
            "Invalid '$claimName' claim: expected CBOR integer or floating-point number"
        )
    }
}