package org.multipaz.util

/**
 * Converts this [UUID] to a `java.util.UUID`.
 *
 * @return the corresponding `java.util.UUID`.
 */
fun UUID.toJavaUuid(): java.util.UUID {
    return java.util.UUID(mostSignificantBits.toLong(), leastSignificantBits.toLong())
}

/**
 * Converts a `java.util.UUID` to a Multipaz [UUID].
 *
 * @param javaUuid the Java UUID instance to convert.
 * @return the corresponding Multipaz [UUID].
 */
fun UUID.Companion.fromJavaUuid(javaUuid: java.util.UUID): UUID {
    return UUID(javaUuid.mostSignificantBits.toULong(), javaUuid.leastSignificantBits.toULong())
}
