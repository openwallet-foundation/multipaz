package org.multipaz.mdoc.engagement

/**
 * Capabilities conveyed during the engagement phase.
 *
 * @param identifier the numerical identifier of the capability, as defined by ISO 18013-5.
 */
enum class Capability(
    val identifier: Int,
) {
    READER_AUTH_ALL_SUPPORT(3),
    EXTENDED_REQUEST_SUPPORT(4)
}
