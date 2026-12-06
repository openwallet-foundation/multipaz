package org.multipaz.prompt

/**
 * Not implemented for JVM platform at this point.
 */
actual open class PlatformConsentOptions {
    override fun equals(other: Any?): Boolean = other != null && this::class == other::class

    override fun hashCode(): Int = this::class.hashCode()

    override fun toString(): String = "PlatformConsentOptions()"
}
